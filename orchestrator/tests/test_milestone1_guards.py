import json
import os
import shutil
import socket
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

ORCHESTRATOR_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = ORCHESTRATOR_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from orchestrator import (
    analysis_store,
    challenge_intake,
    kill_switch,
    resource_config,
    scope_engine,
    worker_controller,
)
from orchestrator.app import database, main

WORKER_TOKEN = "m1-unit-worker-token"
OPERATOR_TOKEN = "m1-unit-operator-token"
_GIB = 1024 ** 3


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _http_json(base_url: str, method: str, path: str, payload=None, headers=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    request = Request(base_url + path, data=data, headers=req_headers, method=method)
    try:
        with urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class ResourceConfigAndDiskGuardTests(unittest.TestCase):
    def test_resource_config_defaults(self):
        cfg = resource_config.load_resource_config({})
        self.assertEqual(cfg.max_concurrent_agents, 1)
        self.assertEqual(cfg.max_docker_workers, 1)
        self.assertEqual(cfg.max_active_lab_targets, 2)
        self.assertEqual(cfg.max_execution_duration_seconds, 600)
        self.assertEqual(cfg.min_free_disk_gb, 10.0)
        self.assertEqual(cfg.max_agent_iterations, 10)
        self.assertEqual(cfg.default_worker_memory_gb, 2.0)
        self.assertEqual(cfg.default_worker_cpus, 2.0)

    def test_invalid_resource_configuration_rejected(self):
        bad_envs = [
            {"MAX_CONCURRENT_AGENTS": "0"},
            {"MAX_CONCURRENT_AGENTS": "abc"},
            {"MAX_CONCURRENT_AGENTS": "999"},
            {"MAX_DOCKER_WORKERS": "-1"},
            {"MAX_ACTIVE_LAB_TARGETS": "true"},
            {"MAX_EXECUTION_DURATION_SECONDS": "2"},
            {"MIN_FREE_DISK_GB": "0.1"},
            {"MIN_FREE_DISK_GB": "nan"},
            {"MAX_AGENT_ITERATIONS": "0"},
            {"DEFAULT_WORKER_MEMORY_GB": "64"},
            {"DEFAULT_WORKER_CPUS": "0"},
        ]
        for env in bad_envs:
            with self.assertRaises(resource_config.ResourceConfigError, msg=str(env)):
                resource_config.load_resource_config(env)

    def test_agent_concurrency_limit(self):
        cfg = resource_config.ResourceConfig(max_concurrent_agents=1)
        self.assertTrue(resource_config.check_agent_concurrency(active_agents=0, config=cfg)["allowed"])
        denied = resource_config.check_agent_concurrency(active_agents=1, config=cfg)
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["max_concurrent_agents"], 1)

    def test_disk_space_threshold_uses_limiting_host_filesystem(self):
        fake_host = shutil._ntuple_diskusage(total=500 * _GIB, used=495 * _GIB, free=5 * _GIB)
        fake_wsl = shutil._ntuple_diskusage(total=1000 * _GIB, used=20 * _GIB, free=980 * _GIB)

        def fake_usage(path):
            return fake_host if str(path).startswith("/mnt/c") else fake_wsl

        cfg = resource_config.ResourceConfig(
            min_free_disk_gb=10.0,
            host_disk_path="/mnt/c",
            wsl_disk_path="/home/user",
        )
        with (
            mock.patch.object(resource_config.Path, "exists", return_value=True),
            mock.patch.object(resource_config.shutil, "disk_usage", side_effect=fake_usage),
        ):
            status = resource_config.check_disk_space(config=cfg)
            self.assertFalse(status["ok"])
            self.assertEqual(status["limiting_filesystem"], "host_disk")
            self.assertEqual(status["effective_free_gb"], 5.0)

            with self.assertRaises(resource_config.DiskSpaceError):
                resource_config.enforce_disk_space(config=cfg, action="test_write")

    def test_insufficient_disk_rejects_intake_and_artifacts_without_deleting(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "proj"
            root.mkdir()
            db_path = root / "test.db"
            database.initialize_database(db_path)
            src = Path(tmpdir) / "keep_me.txt"
            src.write_text("do not delete", encoding="utf-8")

            low_disk = {
                "ok": False,
                "reason": "insufficient_disk_space",
                "limiting_filesystem": "host_disk",
                "effective_free_gb": 2.0,
                "projected_free_gb": 2.0,
                "min_free_disk_gb": 10.0,
                "required_bytes": 100,
                "host_disk": {},
                "wsl_disk": {},
                "docker_storage": "not_queried",
            }
            with mock.patch.object(
                resource_config,
                "check_disk_space",
                return_value=low_disk,
            ):
                with self.assertRaises(challenge_intake.ChallengeIntakeError):
                    challenge_intake.register_challenge(
                        src,
                        name="Blocked",
                        project_root=root,
                        db_path=db_path,
                    )
                self.assertTrue(src.exists())

                with self.assertRaises(resource_config.DiskSpaceError):
                    analysis_store.write_analysis_artifact(
                        challenge_uid="chal-abcdef012345",
                        analysis_id=1,
                        artifact_type="strings",
                        filename="strings.txt",
                        content_bytes=b"hello",
                        project_root=root,
                    )


class KillSwitchAndOperatorAuthApiTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "m1.db"
        self.orig_db_path = database.DB_PATH
        database.DB_PATH = self.db_path
        database.initialize_database(self.db_path)

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "WORKER_API_TOKEN": WORKER_TOKEN,
                "WORKER_ID": "worker-1",
                "OPERATOR_API_TOKEN": OPERATOR_TOKEN,
                "OPERATOR_ID": "ops-admin",
                "MAX_DOCKER_WORKERS": "1",
                "MAX_ACTIVE_LAB_TARGETS": "2",
                "MIN_FREE_DISK_GB": "1.0",
            },
            clear=False,
        )
        self.env_patch.start()

        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(main.app, host="127.0.0.1", port=self.port, log_level="error")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(50):
            try:
                status, _ = _http_json(self.base_url, "GET", "/health")
                if status == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("Test uvicorn server did not start in time")

    def tearDown(self):
        self.server.should_exit = True
        self.thread.join(timeout=5)
        self.env_patch.stop()
        database.DB_PATH = self.orig_db_path
        self.tmpdir.cleanup()

    def _op(self):
        return {"X-Operator-Token": OPERATOR_TOKEN}

    def _wk(self):
        return {"X-Worker-Token": WORKER_TOKEN}

    def test_kill_switch_initial_state_persistence_and_explicit_resume(self):
        code, status = _http_json(self.base_url, "GET", "/system/status")
        self.assertEqual(code, 200)
        self.assertEqual(status["kill_switch"]["state"], "running")
        self.assertFalse(status["kill_switch"]["stopped"])
        self.assertTrue(status["auth_configured"]["worker"])
        self.assertTrue(status["auth_configured"]["operator"])
        self.assertNotIn(OPERATOR_TOKEN, json.dumps(status))
        self.assertNotIn(WORKER_TOKEN, json.dumps(status))

        # Queue a task while running.
        code, queued_task = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {"name": "Queued before stop", "category": "general", "operation": "self_test"},
        )
        self.assertEqual(code, 200)

        # Unauthorized stop attempts (missing, wrong, worker token).
        for hdrs in ({}, {"X-Operator-Token": "wrong"}, self._wk()):
            code, _ = _http_json(
                self.base_url,
                "POST",
                "/system/stop",
                {"reason": "unauthorized"},
                headers=hdrs,
            )
            self.assertEqual(code, 401)

        # Operator stops the system.
        code, stopped = _http_json(
            self.base_url,
            "POST",
            "/system/stop",
            {"reason": "maintenance window"},
            headers=self._op(),
        )
        self.assertEqual(code, 200)
        self.assertEqual(stopped["state"], "stopped")
        self.assertTrue(stopped["stopped"])
        self.assertEqual(stopped["operator_id"], "ops-admin")

        # Persistence verified directly from a fresh DB read (survives restarts).
        fresh_state = kill_switch.get_system_state(db_path=self.db_path)
        self.assertTrue(fresh_state["stopped"])
        self.assertEqual(fresh_state["reason"], "maintenance window")

        # Task creation blocked while stopped (423 Locked).
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {"name": "Blocked task", "category": "general", "operation": "self_test"},
        )
        self.assertEqual(code, 423)

        # Worker claim blocked while stopped (423 Locked) and controller exits cleanly.
        code, _ = _http_json(self.base_url, "POST", "/tasks/claim-next", headers=self._wk())
        self.assertEqual(code, 423)
        with (
            mock.patch.object(worker_controller, "API_BASE", self.base_url),
            mock.patch.object(worker_controller, "WORKER_ID", "worker-1"),
            mock.patch.object(worker_controller, "WORKER_API_TOKEN", WORKER_TOKEN),
        ):
            self.assertEqual(worker_controller.main(), 0)

        # Lab creation blocked while stopped.
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/labs",
            {"name": "Blocked lab", "environment_type": "isolated_docker"},
            headers=self._op(),
        )
        self.assertEqual(code, 423)

        # Unauthorized resume rejected.
        for hdrs in ({}, {"X-Operator-Token": "bad"}, self._wk()):
            code, _ = _http_json(
                self.base_url,
                "POST",
                "/system/resume",
                {"reason": "bad"},
                headers=hdrs,
            )
            self.assertEqual(code, 401)

        # Explicit operator resume restores running state; queued task preserved.
        code, resumed = _http_json(
            self.base_url,
            "POST",
            "/system/resume",
            {"reason": "maintenance complete"},
            headers=self._op(),
        )
        self.assertEqual(code, 200)
        self.assertEqual(resumed["state"], "running")

        code, claimed = _http_json(self.base_url, "POST", "/tasks/claim-next", headers=self._wk())
        self.assertEqual(code, 200)
        self.assertEqual(claimed["id"], queued_task["id"])

        # Audit log never contains raw tokens.
        with database.get_connection(self.db_path) as conn:
            events = [dict(r) for r in conn.execute("SELECT * FROM system_events").fetchall()]
        blob = json.dumps(events)
        self.assertNotIn(OPERATOR_TOKEN, blob)
        self.assertNotIn(WORKER_TOKEN, blob)
        event_names = {e["event"] for e in events}
        self.assertIn("kill_switch_stopped", event_names)
        self.assertIn("kill_switch_resumed", event_names)
        self.assertIn("operator_auth_failed", event_names)

    def test_worker_concurrency_and_lab_target_capacity_enforced(self):
        # Queue 2 tasks; MAX_DOCKER_WORKERS=1 allows 1st claim, blocks 2nd with 429.
        _http_json(self.base_url, "POST", "/tasks", {"name": "T1", "category": "general", "operation": "self_test"})
        _http_json(self.base_url, "POST", "/tasks", {"name": "T2", "category": "general", "operation": "self_test"})
        code1, c1 = _http_json(self.base_url, "POST", "/tasks/claim-next", headers=self._wk())
        self.assertEqual(code1, 200)
        code2, _ = _http_json(self.base_url, "POST", "/tasks/claim-next", headers=self._wk())
        self.assertEqual(code2, 429)

        # Legacy unleased running task (lease_expires_at IS NULL) does not block worker slot.
        _http_json(self.base_url, "POST", f"/tasks/{c1['id']}/complete", {"result": "done"}, headers=self._wk())
        with database.get_connection(self.db_path) as conn:
            conn.execute(
                """INSERT INTO tasks (name, category, operation, status, worker_id, lease_expires_at)
                   VALUES ('legacy', 'general', 'self_test', 'running', 'worker-1', NULL)"""
            )
            conn.commit()
        code3, _ = _http_json(self.base_url, "POST", "/tasks/claim-next", headers=self._wk())
        self.assertEqual(code3, 200)

        # MAX_ACTIVE_LAB_TARGETS=2 blocks 3rd active target with 429.
        code, lab = _http_json(
            self.base_url,
            "POST",
            "/labs",
            {"name": "Cap Lab", "environment_type": "isolated_docker"},
            headers=self._op(),
        )
        self.assertEqual(code, 200)
        for idx in (1, 2):
            code, _ = _http_json(
                self.base_url,
                "POST",
                f"/labs/{lab['id']}/targets",
                {"name": f"T{idx}", "host_identifier": f"172.30.0.{idx}", "environment": "isolated_docker"},
                headers=self._op(),
            )
            self.assertEqual(code, 200)
        code, _ = _http_json(
            self.base_url,
            "POST",
            f"/labs/{lab['id']}/targets",
            {"name": "T3", "host_identifier": "172.30.0.3", "environment": "isolated_docker"},
            headers=self._op(),
        )
        self.assertEqual(code, 429)

    def test_scope_validation_denied_when_kill_switch_stopped(self):
        code, lab = _http_json(
            self.base_url,
            "POST",
            "/labs",
            {"name": "Scope KS Lab", "environment_type": "isolated_docker"},
            headers=self._op(),
        )
        code, tgt = _http_json(
            self.base_url,
            "POST",
            f"/labs/{lab['id']}/targets",
            {"name": "Tgt", "host_identifier": "172.30.0.9", "environment": "isolated_docker"},
            headers=self._op(),
        )
        code, scope = _http_json(
            self.base_url,
            "POST",
            f"/labs/{lab['id']}/scope",
            {
                "target_id": tgt["id"],
                "permitted_actions": ["passive_fingerprint"],
                "approval_required": False,
                "expires_at": database.format_utc(database.utc_now() + timedelta(hours=1)),
            },
            headers=self._op(),
        )
        self.assertEqual(code, 200)

        kill_switch.stop_system("emergency halt", operator_id="ops-admin", db_path=self.db_path)
        with database.get_connection(self.db_path) as conn:
            dec = scope_engine.validate_scope_request(
                conn,
                scope_id=scope["id"],
                target_id=tgt["id"],
                operation="passive_fingerprint",
            )
        self.assertFalse(dec["allowed"])
        self.assertEqual(dec["reason_code"], "system_stopped")

    def test_operator_auth_503_when_unconfigured_and_no_docker_import_in_main(self):
        self.assertNotIn("subprocess", vars(main))
        self.assertNotIn("docker_adapter", vars(main))
        with mock.patch.dict(os.environ, {"OPERATOR_API_TOKEN": ""}, clear=False):
            code, _ = _http_json(
                self.base_url,
                "POST",
                "/system/stop",
                {"reason": "test"},
                headers={"X-Operator-Token": "anything"},
            )
            self.assertEqual(code, 503)

    def test_migration_adds_system_tables_preserving_existing_data(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "mig.db"
            database.initialize_database(db_path)
            with database.get_connection(db_path) as conn:
                conn.execute(
                    "INSERT INTO tasks (name, category, operation) VALUES ('Keep', 'general', 'self_test')"
                )
                conn.execute("DROP TABLE system_events")
                conn.execute("DROP TABLE system_control")
                conn.commit()
            database.initialize_database(db_path)
            database.initialize_database(db_path)
            with database.get_connection(db_path) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)
                self.assertEqual(
                    conn.execute("SELECT state FROM system_control WHERE id = 1").fetchone()["state"],
                    "running",
                )


if __name__ == "__main__":
    unittest.main()
