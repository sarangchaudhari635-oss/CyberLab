import io
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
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

from orchestrator import lab_cli, scope_engine
from orchestrator.app import database, main

TEST_TOKEN = "unit-test-lab-token"
TEST_OPERATOR_TOKEN = "unit-test-operator-token"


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


class LabDatabaseAndScopeTests(unittest.TestCase):
    def test_fresh_database_initialization_has_milestone5_tables(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "fresh.db"
            database.initialize_database(db_path)
            with database.get_connection(db_path) as conn:
                tables = {
                    r["name"]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                for tbl in (
                    "labs",
                    "lab_targets",
                    "lab_scope",
                    "approvals",
                    "research_hypotheses",
                    "research_findings",
                    "tasks",
                    "challenges",
                    "analysis_runs",
                    "analysis_artifacts",
                ):
                    self.assertIn(tbl, tables)

    def test_existing_database_migration_preserves_tasks_and_challenges(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy.db"
            database.initialize_database(db_path)
            with database.get_connection(db_path) as conn:
                conn.execute(
                    "INSERT INTO tasks (name, category, operation) VALUES (?, ?, ?)",
                    ("Existing CTF task", "crypto", "self_test"),
                )
                for tbl in (
                    "research_findings",
                    "research_hypotheses",
                    "approvals",
                    "lab_scope",
                    "lab_targets",
                    "labs",
                ):
                    conn.execute(f"DROP TABLE {tbl}")
                conn.commit()

            database.initialize_database(db_path)
            database.initialize_database(db_path)

            with database.get_connection(db_path) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)
                self.assertEqual(
                    conn.execute("SELECT name FROM tasks").fetchone()["name"],
                    "Existing CTF task",
                )
                for tbl in ("labs", "lab_targets", "lab_scope", "approvals", "research_hypotheses", "research_findings"):
                    self.assertEqual(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0], 0)

    def test_network_and_host_validators_block_public_ips(self):
        self.assertEqual(scope_engine.validate_internal_network("10.10.0.0/24"), "10.10.0.0/24")
        self.assertEqual(scope_engine.validate_internal_network("cyber-platform_isolated"), "cyber-platform_isolated")
        for bad_net in ("0.0.0.0/0", "8.8.8.0/24", "1.1.1.1"):
            with self.assertRaises(ValueError):
                scope_engine.validate_internal_network(bad_net)

        self.assertEqual(scope_engine.validate_target_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(scope_engine.validate_target_host("target-app.lab.local"), "target-app.lab.local")
        for bad_host in ("8.8.8.8", "0.0.0.0", "host/path"):
            with self.assertRaises(ValueError):
                scope_engine.validate_target_host(bad_host)


class LabApiAndWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "lab_test.db"
        self.orig_db_path = database.DB_PATH
        database.DB_PATH = self.db_path
        database.initialize_database(self.db_path)

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "WORKER_API_TOKEN": TEST_TOKEN,
                "WORKER_ID": "worker-1",
                "OPERATOR_API_TOKEN": TEST_OPERATOR_TOKEN,
                "OPERATOR_ID": "test-operator",
                "TASK_LEASE_SECONDS": "60",
                "MAX_TASK_ATTEMPTS": "3",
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
        self.thread.join(timeout=5)
        self.env_patch.stop()
        database.DB_PATH = self.orig_db_path
        self.tmpdir.cleanup()

    def _op_headers(self):
        return {"X-Operator-Token": TEST_OPERATOR_TOKEN}

    def _create_lab(self, name="Research Lab 1", status="active", env="isolated_docker", network="172.28.0.0/24"):
        code, body = _http_json(
            self.base_url,
            "POST",
            "/labs",
            {
                "name": name,
                "description": "Authorized local research lab",
                "environment_type": env,
                "network_identifier": network,
                "status": status,
            },
            headers=self._op_headers(),
        )
        self.assertEqual(code, 200, body)
        return body

    def _create_target(self, lab_id, name="Sample App", host="172.28.0.10", status="active"):
        code, body = _http_json(
            self.base_url,
            "POST",
            f"/labs/{lab_id}/targets",
            {
                "name": name,
                "software_name": "DemoWebApp",
                "software_version": "1.2.3",
                "target_type": "web_app",
                "host_identifier": host,
                "port": 8080,
                "protocol": "http",
                "environment": "isolated_docker",
                "authorization_notes": "Owner-provisioned local container",
                "service_info": "HTTP test service",
                "application_type": "web",
                "technology_stack": "python,sqlite",
                "version_source": "manual",
                "version_confidence": 0.9,
                "status": status,
            },
            headers=self._op_headers(),
        )
        self.assertEqual(code, 200, body)
        return body

    def _create_scope(self, lab_id, target_id=None, **overrides):
        future = database.format_utc(database.utc_now() + timedelta(hours=2))
        payload = {
            "target_id": target_id,
            "permitted_actions": ["http_header_check", "passive_fingerprint"],
            "prohibited_actions": ["destructive_exploit", "dos"],
            "allowed_networks": ["172.28.0.0/24"],
            "approval_required": True,
            "max_requests": 5,
            "max_execution_seconds": 60,
            "expires_at": future,
        }
        payload.update(overrides)
        code, body = _http_json(self.base_url, "POST", f"/labs/{lab_id}/scope", payload, headers=self._op_headers())
        self.assertEqual(code, 200, body)
        return body

    def test_lab_target_relationship_and_invalid_rejections(self):
        lab1 = self._create_lab("Lab A")
        lab2 = self._create_lab("Lab B")
        t1 = self._create_target(lab1["id"], "Target A", "172.28.0.10")

        # Invalid lab rejected
        code, _ = _http_json(self.base_url, "GET", "/labs/9999")
        self.assertEqual(code, 404)
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/labs",
            {"name": "Bad net", "environment_type": "local_vm", "network_identifier": "0.0.0.0/0"},
            headers=self._op_headers(),
        )
        self.assertEqual(code, 400)

        # Invalid target rejected (missing lab / public IP)
        code, _ = _http_json(self.base_url, "GET", "/targets/9999")
        self.assertEqual(code, 404)
        code, _ = _http_json(
            self.base_url,
            "POST",
            f"/labs/{lab1['id']}/targets",
            {
                "name": "Public IP",
                "host_identifier": "8.8.8.8",
                "environment": "internal_lab",
            },
            headers=self._op_headers(),
        )
        self.assertEqual(code, 400)

        # Target-to-lab relationship
        code, targets = _http_json(self.base_url, "GET", f"/labs/{lab1['id']}/targets")
        self.assertEqual(code, 200)
        self.assertEqual([t["id"] for t in targets], [t1["id"]])

        # Cross-lab scope rejected
        code, _ = _http_json(
            self.base_url,
            "POST",
            f"/labs/{lab2['id']}/scope",
            {
                "target_id": t1["id"],
                "permitted_actions": ["passive_fingerprint"],
                "expires_at": database.format_utc(database.utc_now() + timedelta(hours=1)),
            },
            headers=self._op_headers(),
        )
        self.assertEqual(code, 409)

    def test_scope_enforcement_gates(self):
        lab = self._create_lab("Active Lab", status="active")
        inactive_lab = self._create_lab("Inactive Lab", status="inactive")
        t_active = self._create_target(lab["id"], "Active Target", "172.28.0.10", status="active")
        t_inactive = self._create_target(lab["id"], "Inactive Target", "172.28.0.11", status="inactive")
        t_other_lab = self._create_target(inactive_lab["id"], "Other Lab Target", "172.28.0.12", status="active")

        # Expired scope rejected
        expired_scope = self._create_scope(
            lab["id"],
            target_id=t_active["id"],
            approval_required=False,
            expires_at=database.format_utc(database.utc_now() - timedelta(minutes=5)),
        )
        _, dec = _http_json(
            self.base_url,
            "POST",
            f"/scope/{expired_scope['id']}/validate",
            {"target_id": t_active["id"], "operation": "http_header_check"},
        )
        self.assertFalse(dec["allowed"])
        self.assertEqual(dec["reason_code"], "scope_expired")

        # Inactive lab rejected
        inact_lab_scope = self._create_scope(
            inactive_lab["id"], target_id=t_other_lab["id"], approval_required=False
        )
        _, dec = _http_json(
            self.base_url,
            "POST",
            f"/scope/{inact_lab_scope['id']}/validate",
            {"target_id": t_other_lab["id"], "operation": "http_header_check"},
        )
        self.assertFalse(dec["allowed"])
        self.assertEqual(dec["reason_code"], "lab_inactive")

        # Inactive target rejected
        inact_tgt_scope = self._create_scope(
            lab["id"], target_id=t_inactive["id"], approval_required=False
        )
        _, dec = _http_json(
            self.base_url,
            "POST",
            f"/scope/{inact_tgt_scope['id']}/validate",
            {"target_id": t_inactive["id"], "operation": "http_header_check"},
        )
        self.assertFalse(dec["allowed"])
        self.assertEqual(dec["reason_code"], "target_inactive")

        # Unauthorized & prohibited operations rejected
        scope = self._create_scope(
            lab["id"], target_id=t_active["id"], approval_required=False, max_requests=3
        )
        _, dec_unauth = _http_json(
            self.base_url,
            "POST",
            f"/scope/{scope['id']}/validate",
            {"target_id": t_active["id"], "operation": "arbitrary_scan"},
        )
        self.assertFalse(dec_unauth["allowed"])
        self.assertEqual(dec_unauth["reason_code"], "operation_not_permitted")

        _, dec_prohib = _http_json(
            self.base_url,
            "POST",
            f"/scope/{scope['id']}/validate",
            {"target_id": t_active["id"], "operation": "destructive_exploit"},
        )
        self.assertFalse(dec_prohib["allowed"])
        self.assertEqual(dec_prohib["reason_code"], "operation_prohibited")

        # Request budget enforcement
        _, dec_ok = _http_json(
            self.base_url,
            "POST",
            f"/scope/{scope['id']}/validate",
            {"target_id": t_active["id"], "operation": "http_header_check", "request_count": 3},
        )
        self.assertTrue(dec_ok["allowed"])

        _, dec_over = _http_json(
            self.base_url,
            "POST",
            f"/scope/{scope['id']}/validate",
            {"target_id": t_active["id"], "operation": "http_header_check", "request_count": 4},
        )
        self.assertFalse(dec_over["allowed"])
        self.assertEqual(dec_over["reason_code"], "request_budget_exceeded")

    def test_approval_workflow_and_expiration(self):
        lab = self._create_lab()
        target = self._create_target(lab["id"])
        scope = self._create_scope(lab["id"], target_id=target["id"], approval_required=True)

        # Without approval -> denied
        _, dec = _http_json(
            self.base_url,
            "POST",
            f"/scope/{scope['id']}/validate",
            {"target_id": target["id"], "operation": "http_header_check"},
        )
        self.assertFalse(dec["allowed"])
        self.assertEqual(dec["reason_code"], "approval_required")

        # Pending approval -> denied
        code, apr = _http_json(
            self.base_url,
            "POST",
            "/approvals",
            {
                "lab_id": lab["id"],
                "target_id": target["id"],
                "requested_operation": "http_header_check",
                "reason": "Verify HTTP headers in isolated lab",
            },
        )
        self.assertEqual(code, 200)
        self.assertEqual(apr["status"], "pending")

        _, dec_pending = _http_json(
            self.base_url,
            "POST",
            f"/scope/{scope['id']}/validate",
            {"target_id": target["id"], "operation": "http_header_check", "approval_id": apr["id"]},
        )
        self.assertFalse(dec_pending["allowed"])
        self.assertEqual(dec_pending["reason_code"], "approval_not_granted")

        # Human approval granted with future expiry -> allowed
        future_exp = database.format_utc(database.utc_now() + timedelta(minutes=30))
        code, decided = _http_json(
            self.base_url,
            "POST",
            f"/approvals/{apr['id']}/decide",
            {"status": "approved", "approver": "lab-owner", "expires_at": future_exp},
            headers=self._op_headers(),
        )
        self.assertEqual(code, 200)
        self.assertEqual(decided["status"], "approved")

        _, dec_ok = _http_json(
            self.base_url,
            "POST",
            f"/scope/{scope['id']}/validate",
            {"target_id": target["id"], "operation": "http_header_check", "approval_id": apr["id"]},
        )
        self.assertTrue(dec_ok["allowed"])
        self.assertEqual(dec_ok["approval_id"], apr["id"])

        # Expired approval -> denied
        past_exp = database.format_utc(database.utc_now() - timedelta(minutes=5))
        _http_json(
            self.base_url,
            "POST",
            f"/approvals/{apr['id']}/decide",
            {"status": "approved", "approver": "lab-owner", "expires_at": past_exp},
            headers=self._op_headers(),
        )
        _, dec_exp = _http_json(
            self.base_url,
            "POST",
            f"/scope/{scope['id']}/validate",
            {"target_id": target["id"], "operation": "http_header_check", "approval_id": apr["id"]},
        )
        self.assertFalse(dec_exp["allowed"])
        self.assertEqual(dec_exp["reason_code"], "approval_expired")

        # Listing and retrieval endpoints work
        code, all_apr = _http_json(self.base_url, "GET", "/approvals")
        self.assertEqual(code, 200)
        self.assertEqual(len(all_apr), 1)
        code, one_apr = _http_json(self.base_url, "GET", f"/approvals/{apr['id']}")
        self.assertEqual(code, 200)
        self.assertEqual(one_apr["id"], apr["id"])

    def test_hypotheses_and_findings_separation_and_validation(self):
        lab = self._create_lab()
        target = self._create_target(lab["id"])

        # Hypothesis defaults to proposed and cannot be marked confirmed directly.
        code, _ = _http_json(
            self.base_url,
            "POST",
            f"/targets/{target['id']}/hypotheses",
            {
                "hypothesis_title": "Possible path traversal",
                "vulnerability_category": "Path Traversal",
                "description": "File download parameter warrants review",
                "status": "confirmed",
            },
        )
        self.assertEqual(code, 400)

        code, hyp = _http_json(
            self.base_url,
            "POST",
            f"/targets/{target['id']}/hypotheses",
            {
                "hypothesis_title": "Possible path traversal",
                "vulnerability_category": "Path Traversal",
                "description": "File download parameter warrants review",
                "rationale": "Unverified observation from manual spec review",
                "confidence": 0.4,
            },
        )
        self.assertEqual(code, 200)
        self.assertEqual(hyp["status"], "proposed")

        # Hypotheses list does not create confirmed findings automatically.
        code, findings = _http_json(self.base_url, "GET", "/research/findings")
        self.assertEqual(code, 200)
        self.assertEqual(findings, [])

        # Invalid finding status rejected.
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/research/findings",
            {
                "lab_id": lab["id"],
                "target_id": target["id"],
                "title": "Bad status",
                "severity": "medium",
                "validation_status": "auto_exploited",
            },
        )
        self.assertEqual(code, 400)

        # Confirmed finding without evidence rejected.
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/research/findings",
            {
                "lab_id": lab["id"],
                "target_id": target["id"],
                "hypothesis_id": hyp["id"],
                "title": "Missing evidence",
                "severity": "high",
                "validation_status": "confirmed",
            },
        )
        self.assertEqual(code, 400)

        # Traversal in evidence_reference rejected.
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/research/findings",
            {
                "lab_id": lab["id"],
                "target_id": target["id"],
                "title": "Traversal evidence",
                "severity": "high",
                "validation_status": "confirmed",
                "evidence_reference": "../../etc/passwd",
            },
        )
        self.assertEqual(code, 400)

        # Valid confirmed finding with evidence reference accepted.
        code, finding = _http_json(
            self.base_url,
            "POST",
            "/research/findings",
            {
                "lab_id": lab["id"],
                "target_id": target["id"],
                "hypothesis_id": hyp["id"],
                "title": "Verified lab finding",
                "severity": "medium",
                "validation_status": "confirmed",
                "evidence_reference": "artifact:12",
                "reproduction_notes": "Verified manually in isolated lab",
                "remediation": "Canonicalize paths server-side",
            },
        )
        self.assertEqual(code, 200)
        self.assertEqual(finding["validation_status"], "confirmed")

        # Existing CTF endpoints remain functional.
        code, task = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {"name": "CTF check", "category": "general", "operation": "self_test"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(task["status"], "queued")

    def test_lab_cli_commands(self):
        with mock.patch.object(database, "DB_PATH", self.db_path):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = lab_cli.main(
                    [
                        "lab",
                        "create",
                        "--name",
                        "CLI Lab",
                        "--environment-type",
                        "isolated_docker",
                        "--network",
                        "172.29.0.0/24",
                    ]
                )
            self.assertEqual(rc, 0)
            lab = json.loads(out.getvalue())

            out = io.StringIO()
            with redirect_stdout(out):
                rc = lab_cli.main(
                    [
                        "target",
                        "register",
                        "--lab-id",
                        str(lab["id"]),
                        "--name",
                        "CLI Target",
                        "--host",
                        "172.29.0.5",
                        "--environment",
                        "isolated_docker",
                    ]
                )
            self.assertEqual(rc, 0)
            tgt = json.loads(out.getvalue())

            for cmd in (
                ["lab", "list"],
                ["lab", "info", str(lab["id"])],
                ["target", "list"],
                ["target", "info", str(tgt["id"])],
                ["scope", "list"],
                ["research", "hypotheses", str(tgt["id"])],
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(lab_cli.main(cmd), 0)
                json.loads(buf.getvalue())


if __name__ == "__main__":
    unittest.main()
