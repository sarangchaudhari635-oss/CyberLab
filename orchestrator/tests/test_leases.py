import json
import os
import secrets
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import uvicorn
from fastapi import Header, HTTPException

# Ensure `orchestrator` is importable when running unittest from repo root or subdir.
ORCHESTRATOR_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = ORCHESTRATOR_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from orchestrator import worker_controller
from orchestrator.app import database, main

TEST_TOKEN = "unit-test-worker-token"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _http_json(base_url: str, method: str, path: str, payload=None, headers=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    request = Request(
        base_url + path,
        data=data,
        headers=req_headers,
        method=method,
    )
    try:
        with urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = {"raw": body}
        return exc.code, parsed


class DatabaseMigrationTests(unittest.TestCase):
    def test_fresh_database_initialization(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "fresh.db"
            database.initialize_database(db_path)

            with database.get_connection(db_path) as conn:
                columns = {
                    row["name"]: dict(row)
                    for row in conn.execute("PRAGMA table_info(tasks)")
                }
                indexes = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'index'"
                    )
                }

                for col in (
                    "id",
                    "name",
                    "category",
                    "operation",
                    "status",
                    "created_at",
                    "worker_id",
                    "started_at",
                    "finished_at",
                    "result",
                    "error",
                    "lease_expires_at",
                    "attempt_count",
                ):
                    self.assertIn(col, columns)

                self.assertEqual(columns["attempt_count"]["dflt_value"], "0")
                self.assertIn("idx_tasks_status", indexes)
                self.assertIn("idx_tasks_lease_expiry", indexes)

                conn.execute(
                    "INSERT INTO tasks (name, category, operation) VALUES (?, ?, ?)",
                    ("Fresh task", "general", "self_test"),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM tasks").fetchone()
                self.assertEqual(row["attempt_count"], 0)
                self.assertIsNone(row["lease_expires_at"])

    def test_migration_on_existing_legacy_database(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy.db"
            conn = sqlite3.connect(db_path)
            conn.execute("""
                CREATE TABLE tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'queued',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    worker_id TEXT,
                    started_at DATETIME,
                    finished_at DATETIME,
                    result TEXT,
                    error TEXT,
                    operation TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE task_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id INTEGER NOT NULL,
                    event TEXT NOT NULL,
                    details TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(task_id) REFERENCES tasks(id)
                )
            """)
            conn.execute(
                """INSERT INTO tasks (name, category, status, worker_id, operation)
                   VALUES (?, ?, ?, ?, ?)""",
                ("Old running task", "general", "running", "worker-01", "self_test"),
            )
            conn.execute(
                """INSERT INTO tasks (name, category, status, operation)
                   VALUES (?, ?, ?, ?)""",
                ("Old queued task", "crypto", "queued", "self_test"),
            )
            conn.execute(
                """INSERT INTO task_events (task_id, event, details)
                   VALUES (?, ?, ?)""",
                (1, "created", "Legacy event"),
            )
            conn.commit()
            conn.close()

            # Running initialization twice verifies idempotency.
            database.initialize_database(db_path)
            database.initialize_database(db_path)

            with database.get_connection(db_path) as conn:
                columns = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(tasks)")
                }
                self.assertIn("lease_expires_at", columns)
                self.assertIn("attempt_count", columns)

                rows = conn.execute("SELECT * FROM tasks ORDER BY id").fetchall()
                self.assertEqual(len(rows), 2)
                self.assertEqual(rows[0]["name"], "Old running task")
                self.assertEqual(rows[0]["status"], "running")
                self.assertEqual(rows[0]["attempt_count"], 0)
                self.assertIsNone(rows[0]["lease_expires_at"])
                self.assertEqual(rows[1]["name"], "Old queued task")
                self.assertEqual(rows[1]["attempt_count"], 0)

                events = conn.execute("SELECT * FROM task_events").fetchall()
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["details"], "Legacy event")

    def test_migration_adds_missing_operation_column(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "older_legacy.db"
            conn = sqlite3.connect(db_path)
            conn.execute("""
                CREATE TABLE tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'queued',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()
            conn.close()

            database.initialize_database(db_path)

            with database.get_connection(db_path) as conn:
                columns = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(tasks)")
                }
                for col in ("operation", "lease_expires_at", "attempt_count"):
                    self.assertIn(col, columns)


class LeaseApiTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_tasks.db"

        self.orig_db_path = database.DB_PATH
        database.DB_PATH = self.db_path
        database.initialize_database(self.db_path)

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "WORKER_API_TOKEN": TEST_TOKEN,
                "WORKER_ID": "worker-1",
                "TASK_LEASE_SECONDS": "60",
                "MAX_TASK_ATTEMPTS": "3",
                "MAX_DOCKER_WORKERS": "2",
            },
            clear=False,
        )
        self.env_patch.start()

        # Test-only override allowing simulation of two authenticated worker IDs.
        def _test_auth(
            x_worker_token: str | None = Header(default=None, alias="X-Worker-Token"),
            x_test_worker_id: str | None = Header(default=None, alias="X-Test-Worker-Id"),
        ) -> str:
            if not x_worker_token or not secrets.compare_digest(
                x_worker_token, TEST_TOKEN
            ):
                raise HTTPException(401, "Invalid or missing worker token")
            return (x_test_worker_id or os.getenv("WORKER_ID", "worker-1")).strip()

        main.app.dependency_overrides[main.authenticate_worker] = _test_auth

        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(
            main.app,
            host="127.0.0.1",
            port=self.port,
            log_level="error",
        )
        self.server = uvicorn.Server(config)
        self.server_thread = threading.Thread(target=self.server.run, daemon=True)
        self.server_thread.start()

        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                status, _ = _http_json(self.base_url, "GET", "/health")
                if status == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("Test uvicorn server did not start in time")

    def tearDown(self):
        self.server.should_exit = True
        self.server_thread.join(timeout=5)
        main.app.dependency_overrides.clear()
        self.env_patch.stop()
        database.DB_PATH = self.orig_db_path
        self.tmpdir.cleanup()

    def _headers(self, worker_id: str = "worker-1", token: str = TEST_TOKEN) -> dict:
        return {
            "X-Worker-Token": token,
            "X-Test-Worker-Id": worker_id,
        }

    def _create_task(self, name="Test task", category="general", operation="self_test") -> int:
        status, body = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {"name": name, "category": category, "operation": operation},
        )
        self.assertEqual(status, 200, body)
        return body["id"]

    def _get_task_row(self, task_id: int) -> dict:
        with database.get_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            return dict(row) if row else None

    def _get_events(self, task_id: int) -> list[dict]:
        with database.get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM task_events WHERE task_id = ? ORDER BY id",
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def _set_lease(self, task_id: int, value: str | None):
        with database.get_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE tasks SET lease_expires_at = ? WHERE id = ?",
                (value, task_id),
            )
            conn.commit()

    def test_real_authentication_still_enforced(self):
        main.app.dependency_overrides.clear()
        status, _ = _http_json(self.base_url, "POST", "/tasks/claim-next")
        self.assertEqual(status, 401)
        status, _ = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers={"X-Worker-Token": "wrong-token"},
        )
        self.assertEqual(status, 401)
        status, body = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers={"X-Worker-Token": TEST_TOKEN},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "empty")

    def test_successful_task_claim_sets_lease_and_clears_stale_fields(self):
        task_id = self._create_task()
        with database.get_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE tasks SET result = 'stale-result', error = 'stale-error' WHERE id = ?",
                (task_id,),
            )
            conn.commit()

        before = database.utc_now()
        status, claimed = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-1"),
        )
        after = database.utc_now()

        self.assertEqual(status, 200)
        self.assertEqual(claimed["id"], task_id)
        self.assertEqual(claimed["status"], "running")
        self.assertEqual(claimed["worker_id"], "worker-1")
        self.assertEqual(claimed["attempt_count"], 1)

        row = self._get_task_row(task_id)
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["worker_id"], "worker-1")
        self.assertEqual(row["attempt_count"], 1)
        self.assertIsNone(row["result"])
        self.assertIsNone(row["error"])
        self.assertIsNone(row["finished_at"])
        self.assertIsNotNone(row["started_at"])
        self.assertIsNotNone(row["lease_expires_at"])

        lease_dt = database.parse_utc(row["lease_expires_at"])
        self.assertIsNotNone(lease_dt)
        self.assertGreaterEqual(lease_dt, before + timedelta(seconds=59))
        self.assertLessEqual(lease_dt, after + timedelta(seconds=61))

        events = self._get_events(task_id)
        self.assertEqual([e["event"] for e in events], ["created", "claimed"])

    def test_two_workers_cannot_claim_same_task_claim_next(self):
        task_id = self._create_task()
        barrier = threading.Barrier(2)
        results = {}

        def worker_claim(name: str):
            barrier.wait()
            results[name] = _http_json(
                self.base_url,
                "POST",
                "/tasks/claim-next",
                headers=self._headers(name),
            )

        t1 = threading.Thread(target=worker_claim, args=("worker-A",))
        t2 = threading.Thread(target=worker_claim, args=("worker-B",))
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)

        statuses = [results["worker-A"][1]["status"], results["worker-B"][1]["status"]]
        self.assertEqual(sorted(statuses), ["empty", "running"])

        row = self._get_task_row(task_id)
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["attempt_count"], 1)
        self.assertIn(row["worker_id"], {"worker-A", "worker-B"})

    def test_two_workers_cannot_claim_same_task_by_id(self):
        task_id = self._create_task()
        barrier = threading.Barrier(2)
        results = {}

        def worker_claim(name: str):
            barrier.wait()
            results[name] = _http_json(
                self.base_url,
                "POST",
                f"/tasks/{task_id}/claim",
                headers=self._headers(name),
            )

        t1 = threading.Thread(target=worker_claim, args=("worker-A",))
        t2 = threading.Thread(target=worker_claim, args=("worker-B",))
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)

        codes = sorted([results["worker-A"][0], results["worker-B"][0]])
        self.assertEqual(codes, [200, 409])

        row = self._get_task_row(task_id)
        self.assertEqual(row["attempt_count"], 1)

    def test_heartbeat_extends_valid_lease_without_audit_spam(self):
        task_id = self._create_task()
        status, claimed = _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/claim",
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 200)

        short_lease = database.format_utc(database.utc_now() + timedelta(seconds=10))
        self._set_lease(task_id, short_lease)
        events_before = self._get_events(task_id)

        status, body = _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/heartbeat",
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["id"], task_id)
        self.assertEqual(body["worker_id"], "worker-1")

        extended = database.parse_utc(body["lease_expires_at"])
        self.assertGreater(extended, database.parse_utc(short_lease))

        row = self._get_task_row(task_id)
        self.assertEqual(row["lease_expires_at"], body["lease_expires_at"])

        events_after = self._get_events(task_id)
        self.assertEqual(len(events_after), len(events_before))

    def test_heartbeat_rejected_for_wrong_worker(self):
        task_id = self._create_task()
        _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/claim",
            headers=self._headers("worker-1"),
        )
        before_row = self._get_task_row(task_id)

        status, body = _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/heartbeat",
            headers=self._headers("worker-2"),
        )
        self.assertEqual(status, 409, body)

        after_row = self._get_task_row(task_id)
        self.assertEqual(after_row["lease_expires_at"], before_row["lease_expires_at"])
        self.assertEqual(after_row["worker_id"], "worker-1")

    def test_heartbeat_rejected_after_expiration_and_does_not_revive(self):
        task_id = self._create_task()
        _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/claim",
            headers=self._headers("worker-1"),
        )
        expired_str = database.format_utc(database.utc_now() - timedelta(seconds=5))
        self._set_lease(task_id, expired_str)

        status, body = _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/heartbeat",
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 409, body)

        row = self._get_task_row(task_id)
        self.assertEqual(row["lease_expires_at"], expired_str)

    def test_expired_task_returned_to_queue_and_reclaimed(self):
        task_id = self._create_task()
        status, _ = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 200)

        # Simulate SQLite CURRENT_TIMESTAMP-style UTC string in the past.
        expired_sqlite = (database.utc_now() - timedelta(seconds=30)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        self._set_lease(task_id, expired_sqlite)

        # Claiming triggers recovery first, requeues task, then re-claims it.
        status, reclaimed = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-2"),
        )
        self.assertEqual(status, 200)
        self.assertEqual(reclaimed["id"], task_id)
        self.assertEqual(reclaimed["worker_id"], "worker-2")
        self.assertEqual(reclaimed["attempt_count"], 2)

        events = [e["event"] for e in self._get_events(task_id)]
        self.assertEqual(events, ["created", "claimed", "recovered", "claimed"])

    def test_expired_task_requeued_clears_assignment_and_lease(self):
        task_id = self._create_task()
        _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-1"),
        )
        expired_str = database.format_utc(database.utc_now() - timedelta(seconds=10))
        self._set_lease(task_id, expired_str)

        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            recovered = main.recover_expired_leases(conn, database.utc_now(), 3)
            conn.commit()

        self.assertEqual(recovered, [{"id": task_id, "action": "requeued"}])
        row = self._get_task_row(task_id)
        self.assertEqual(row["status"], "queued")
        self.assertIsNone(row["worker_id"])
        self.assertIsNone(row["started_at"])
        self.assertIsNone(row["lease_expires_at"])
        self.assertEqual(row["attempt_count"], 1)

        events = self._get_events(task_id)
        self.assertEqual(events[-1]["event"], "recovered")

    def test_task_marked_failed_after_max_attempts(self):
        task_id = self._create_task()
        for attempt in range(1, 4):
            status, claimed = _http_json(
                self.base_url,
                "POST",
                "/tasks/claim-next",
                headers=self._headers(f"worker-{attempt}"),
            )
            self.assertEqual(status, 200)
            self.assertEqual(claimed["attempt_count"], attempt)
            expired_str = database.format_utc(database.utc_now() - timedelta(seconds=5))
            self._set_lease(task_id, expired_str)

        # Next claim attempt must mark the task failed instead of requeuing.
        status, body = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-4"),
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "empty")

        row = self._get_task_row(task_id)
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["attempt_count"], 3)
        self.assertIsNone(row["lease_expires_at"])
        self.assertIsNotNone(row["finished_at"])
        self.assertIn("maximum attempts", row["error"].lower())

        events = [e["event"] for e in self._get_events(task_id)]
        self.assertEqual(
            events,
            ["created", "claimed", "recovered", "claimed", "recovered", "claimed", "failed"],
        )

    def test_stale_worker_cannot_complete_or_fail_expired_task(self):
        task_id = self._create_task()
        _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-1"),
        )
        expired_str = database.format_utc(database.utc_now() - timedelta(seconds=5))
        self._set_lease(task_id, expired_str)

        status, body = _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/complete",
            {"result": "late result"},
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 409, body)

        status, body = _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/fail",
            {"error": "late error"},
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 409, body)

        row = self._get_task_row(task_id)
        self.assertEqual(row["status"], "running")
        self.assertIsNone(row["result"])
        self.assertIsNone(row["error"])
        self.assertIsNone(row["finished_at"])

    def test_valid_worker_completes_task(self):
        task_id = self._create_task()
        _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-1"),
        )
        status, body = _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/complete",
            {"result": "self-test ok"},
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "completed")

        row = self._get_task_row(task_id)
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["result"], "self-test ok")
        self.assertIsNotNone(row["finished_at"])
        self.assertIsNone(row["lease_expires_at"])

        events = [e["event"] for e in self._get_events(task_id)]
        self.assertEqual(events, ["created", "claimed", "completed"])

    def test_valid_worker_reports_failure(self):
        task_id = self._create_task()
        _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-1"),
        )
        status, body = _http_json(
            self.base_url,
            "POST",
            f"/tasks/{task_id}/fail",
            {"error": "simulated failure"},
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "failed")

        row = self._get_task_row(task_id)
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error"], "simulated failure")
        self.assertIsNotNone(row["finished_at"])
        self.assertIsNone(row["lease_expires_at"])

        events = [e["event"] for e in self._get_events(task_id)]
        self.assertEqual(events, ["created", "claimed", "failed"])

    def test_unsupported_operations_never_claimed(self):
        with database.get_connection(self.db_path) as conn:
            c1 = conn.execute(
                "INSERT INTO tasks (name, category, operation) VALUES (?, ?, ?)",
                ("Null op", "general", None),
            )
            null_id = c1.lastrowid
            c2 = conn.execute(
                "INSERT INTO tasks (name, category, operation) VALUES (?, ?, ?)",
                ("Unsupported op", "general", "shell_exec"),
            )
            bad_id = c2.lastrowid
            conn.commit()

        # claim-next must skip both.
        status, body = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "empty")

        # Direct claim/{id} must reject both.
        for bad_task_id in (null_id, bad_id):
            status, body = _http_json(
                self.base_url,
                "POST",
                f"/tasks/{bad_task_id}/claim",
                headers=self._headers("worker-1"),
            )
            self.assertEqual(status, 409, body)
            self.assertEqual(self._get_task_row(bad_task_id)["status"], "queued")

    def test_legacy_running_task_with_null_lease_not_altered_and_fails_closed(self):
        with database.get_connection(self.db_path) as conn:
            cursor = conn.execute(
                """INSERT INTO tasks (name, category, operation, status, worker_id, lease_expires_at)
                   VALUES (?, ?, ?, 'running', 'worker-1', NULL)""",
                ("Legacy running", "general", "self_test"),
            )
            legacy_id = cursor.lastrowid
            conn.commit()

        # claim-next runs recovery but leaves legacy NULL-lease row alone.
        status, body = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers=self._headers("worker-1"),
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "empty")
        self.assertEqual(self._get_task_row(legacy_id)["status"], "running")

        # Heartbeat, complete, and fail fail closed when lease_expires_at is NULL.
        for path, payload in (
            (f"/tasks/{legacy_id}/heartbeat", None),
            (f"/tasks/{legacy_id}/complete", {"result": "x"}),
            (f"/tasks/{legacy_id}/fail", {"error": "x"}),
        ):
            status, _ = _http_json(
                self.base_url,
                "POST",
                path,
                payload,
                headers=self._headers("worker-1"),
            )
            self.assertEqual(status, 409)

    def test_worker_controller_self_test_and_heartbeat_and_rejection(self):
        task_id = self._create_task(operation="self_test")
        main.app.dependency_overrides.clear()

        with (
            mock.patch.object(worker_controller, "API_BASE", self.base_url),
            mock.patch.object(worker_controller, "WORKER_ID", "worker-1"),
            mock.patch.object(worker_controller, "WORKER_API_TOKEN", TEST_TOKEN),
        ):
            exit_code = worker_controller.main()
            self.assertEqual(exit_code, 0)

            row = self._get_task_row(task_id)
            self.assertEqual(row["status"], "completed")
            self.assertIn("Controller self-test passed", row["result"])
            self.assertIsNone(row["lease_expires_at"])

            # Verify send_heartbeat helper works on a claimed task.
            hb_task_id = self._create_task(operation="self_test")
            status, claimed = _http_json(
                self.base_url,
                "POST",
                f"/tasks/{hb_task_id}/claim",
                headers={"X-Worker-Token": TEST_TOKEN},
            )
            self.assertEqual(status, 200)
            hb_resp = worker_controller.send_heartbeat(hb_task_id)
            self.assertEqual(hb_resp["status"], "running")
            self.assertEqual(hb_resp["id"], hb_task_id)

        # Verify controller rejects unsupported operations without executing.
        reported = {}

        def fake_api_post(path, payload=None):
            if path == "/tasks/claim-next":
                return {
                    "id": 999,
                    "worker_id": "worker-1",
                    "operation": "arbitrary_shell",
                    "status": "running",
                }
            reported["path"] = path
            reported["payload"] = payload
            return {"status": "failed"}

        with (
            mock.patch.object(worker_controller, "WORKER_ID", "worker-1"),
            mock.patch.object(worker_controller, "WORKER_API_TOKEN", TEST_TOKEN),
            mock.patch.object(worker_controller, "api_get", return_value={"kill_switch": {"stopped": False}}),
            mock.patch.object(worker_controller, "api_post", side_effect=fake_api_post),
        ):
            exit_code = worker_controller.main()
            self.assertEqual(exit_code, 1)
            self.assertEqual(reported["path"], "/tasks/999/fail")
            self.assertIn("not supported", reported["payload"]["error"].lower())


if __name__ == "__main__":
    unittest.main()
