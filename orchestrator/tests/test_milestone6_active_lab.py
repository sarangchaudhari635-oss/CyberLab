import hashlib
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

import uvicorn

ORCHESTRATOR_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = ORCHESTRATOR_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from orchestrator import kill_switch
from orchestrator.app import database, main
from orchestrator.app.agents import AgentRuntime, seed_default_agents
from orchestrator.app.execution import (
    EvidenceStore,
    ExecutionBroker,
    ExecutionKillSwitchError,
    ExecutionPolicyError,
    ExecutionRequestInput,
    compute_request_hash,
)
from orchestrator.app.execution.lab_runners import (
    run_auth_boundary_check,
    run_controlled_file_access_check,
    run_http_header_check,
    run_input_validation_check,
    run_response_comparison_check,
    run_service_version_check,
    run_tls_config_check,
)
from orchestrator.app.execution.network_policy import resolve_and_validate_target
from orchestrator.app.execution.research_executor import ResearchExecutor
from orchestrator.app.knowledge import KnowledgeService
from orchestrator.app.workflows import WorkflowEngine, WorkflowRunCreateRequest, WorkflowScheduler, seed_default_workflows

OP_TOKEN = "unit-test-m6-op-token"
WK_TOKEN = "unit-test-m6-wk-token"
DEMO_AUTH_SECRET = "mock-lab-auth-token-value"


class _LocalMockLabHandler(BaseHTTPRequestHandler):
    server_version = "MockLabApp/2.1"

    def _send(self, code, body: bytes, content_type="text/plain", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Set-Cookie", "session=SUPER_SECRET_COOKIE; HttpOnly")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/redirect-public":
            self.send_response(302)
            self.send_header("Location", "https://8.8.8.8/evil")
            self.end_headers()
        elif parsed.path == "/large":
            self._send(200, b"A" * 50000)
        elif parsed.path == "/protected":
            if self.headers.get("X-Lab-Test-Token") == DEMO_AUTH_SECRET:
                self._send(200, b"authorized")
            else:
                self._send(401, b"unauthorized")
        elif parsed.path == "/search":
            q = parse_qs(parsed.query).get("q", [""])[0]
            self._send(200, f"res:{html.escape(q)}".encode(), "text/html")
        elif parsed.path == "/canary/public.txt":
            self._send(200, b"LAB_CANARY_OK")
        elif parsed.path == "/v2":
            self._send(200, b"version two content")
        else:
            self._send(200, b"hello lab")

    def log_message(self, *_a):
        return


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _http_json(base_url, method, path, payload=None, headers=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = Request(base_url + path, data=data, headers=hdrs, method=method)
    try:
        with urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class Milestone6ActiveLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http_server = HTTPServer(("127.0.0.1", 0), _LocalMockLabHandler)
        cls.http_port = cls.http_server.server_address[1]
        cls.http_thread = threading.Thread(target=cls.http_server.serve_forever, daemon=True)
        cls.http_thread.start()

        # Simple passive TCP banner server
        cls.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.tcp_sock.bind(("127.0.0.1", 0))
        cls.tcp_sock.listen(5)
        cls.tcp_port = cls.tcp_sock.getsockname()[1]
        cls.tcp_stop = threading.Event()

        def _tcp_loop():
            cls.tcp_sock.settimeout(0.2)
            while not cls.tcp_stop.is_set():
                try:
                    conn, _ = cls.tcp_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    try:
                        conn.sendall(b"220 MockService 1.0 Ready\r\n")
                    except OSError:
                        pass

        cls.tcp_thread = threading.Thread(target=_tcp_loop, daemon=True)
        cls.tcp_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.http_server.shutdown()
        cls.http_server.server_close()
        cls.tcp_stop.set()
        cls.tcp_sock.close()

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name) / "proj"
        self.root.mkdir()
        self.vault_root = Path(self.tmpdir.name) / "AI Ecosystem"
        self.vault_root.mkdir()
        self.db_path = self.root / "m6.db"
        database.initialize_database(self.db_path)
        self.ev_store = EvidenceStore(evidence_root=self.root / "evidence")
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "MIN_FREE_DISK_GB": "1.0",
                "MAX_DOCKER_WORKERS": "1",
                "LAB_TEST_TOKEN_ACCT1": DEMO_AUTH_SECRET,
                "OPERATOR_API_TOKEN": OP_TOKEN,
                "OPERATOR_ID": "ops",
                "WORKER_API_TOKEN": WK_TOKEN,
                "WORKER_ID": "w1",
                "DISABLE_WORKFLOW_SCHEDULER": "1",
            },
            clear=False,
        )
        self.env_patch.start()
        self.target = {
            "id": 1, "lab_id": 1, "host_identifier": "127.0.0.1",
            "port": self.http_port, "protocol": "http",
            "permitted_ports_json": json.dumps([self.http_port]),
            "permitted_protocols_json": json.dumps(["http"]),
            "authorization_status": "authorized", "status": "active",
        }

    def tearDown(self):
        self.env_patch.stop()
        self.tmpdir.cleanup()

    def test_network_policy_dns_rebinding_port_and_public_ip_protections(self):
        # Public IP rejected
        with self.assertRaises(ExecutionPolicyError):
            resolve_and_validate_target({**self.target, "host_identifier": "8.8.8.8"})

        # Out-of-scope port rejected
        with self.assertRaises(ExecutionPolicyError) as ctx:
            resolve_and_validate_target(self.target, port_override=9999)
        self.assertEqual(ctx.exception.reason_code, "port_not_permitted")

        # Out-of-scope CIDR rejected
        with self.assertRaises(ExecutionPolicyError) as ctx:
            resolve_and_validate_target(self.target, allowed_networks=["10.0.0.0/24"])
        self.assertEqual(ctx.exception.reason_code, "ip_outside_allowed_networks")

        # DNS rebinding (hostname resolves to one private + one public IP) rejected!
        def fake_rebinding_dns(_host, _port, type=0):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", self.http_port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", self.http_port)),
            ]

        hostname_tgt = {**self.target, "host_identifier": "app.lab.local"}
        with self.assertRaises(ExecutionPolicyError) as ctx:
            resolve_and_validate_target(hostname_tgt, resolver=fake_rebinding_dns)
        self.assertEqual(ctx.exception.reason_code, "public_or_unspecified_ip_forbidden")

        # Valid private hostname pins IP safely
        def fake_private_dns(_host, _port, type=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", self.http_port))]

        resolved = resolve_and_validate_target(hostname_tgt, allowed_networks=["127.0.0.0/8"], resolver=fake_private_dns)
        self.assertEqual(resolved["pinned_ip"], "127.0.0.1")

    def test_all_active_runners_against_local_mock_servers(self):
        # 1. HTTP header check + header redaction (Set-Cookie redacted!)
        hres = run_http_header_check(target=self.target, parameters={"path": "/"}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=4096)
        self.assertEqual(hres["diagnostics"]["status_code"], 200)
        self.assertEqual(hres["diagnostics"]["headers"]["Set-Cookie"], "[REDACTED]")
        self.assertNotIn("SUPER_SECRET_COOKIE", json.dumps(hres))

        # 2. Redirect to public IP is NOT followed
        rres = run_http_header_check(target=self.target, parameters={"path": "/redirect-public"}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=4096)
        self.assertEqual(rres["diagnostics"]["status_code"], 302)
        self.assertTrue(rres["diagnostics"]["redirect"]["blocked"])
        self.assertFalse(rres["diagnostics"]["redirect"]["same_origin"])

        # 3. Response size limit enforced
        lres = run_http_header_check(target=self.target, parameters={"path": "/large"}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=1024)
        self.assertTrue(lres["diagnostics"]["body_truncated"])
        self.assertEqual(lres["diagnostics"]["body_size"], 1024)

        # 4. Service identification (HTTP + raw TCP banner)
        sres = run_service_version_check(target=self.target, parameters={"path": "/"}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=4096)
        self.assertIn("MockLabApp", sres["diagnostics"]["service_headers"].get("Server", ""))

        tcp_target = {**self.target, "port": self.tcp_port, "protocol": "tcp", "permitted_ports_json": json.dumps([self.tcp_port]), "permitted_protocols_json": json.dumps(["tcp"])}
        tres = run_service_version_check(target=tcp_target, parameters={}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=1024)
        self.assertIn("MockService 1.0", tres["diagnostics"]["banner"])

        # 5. Auth boundary observation (never stores secret token!)
        ares = run_auth_boundary_check(target=self.target, parameters={"path": "/protected", "test_account_ref": "ACCT1"}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=4096)
        self.assertEqual(ares["diagnostics"]["unauth_status_code"], 401)
        self.assertEqual(ares["diagnostics"]["auth_status_code"], 200)
        self.assertTrue(ares["diagnostics"]["boundary_enforced"])
        self.assertNotIn(DEMO_AUTH_SECRET, json.dumps(ares))

        # 6. Safe input-validation check
        ires = run_input_validation_check(target=self.target, parameters={"path": "/search", "parameter_name": "q", "probe_id": "angle_brackets"}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=4096)
        self.assertFalse(ires["diagnostics"]["marker_reflected_raw"])  # Properly HTML-escaped

        # 7. Controlled file-access canary check
        fres = run_controlled_file_access_check(target=self.target, parameters={"path": "/canary", "canary_file_ref": "public.txt"}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=4096)
        self.assertEqual(fres["diagnostics"]["status_code"], 200)

        # 8. Response comparison
        cres = run_response_comparison_check(target=self.target, parameters={"baseline_path": "/", "test_path": "/v2"}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=4096)
        self.assertFalse(cres["diagnostics"]["body_sha256_match"])

        # 9. TLS inspection records cert verification failure cleanly without weakening TLS
        tls_target = {**self.target, "protocol": "https", "permitted_protocols_json": json.dumps(["https"])}
        fake_sock = mock.MagicMock()
        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError(1, "self-signed certificate")
        with (
            mock.patch("orchestrator.app.execution.lab_runners.socket.create_connection", return_value=fake_sock),
            mock.patch("orchestrator.app.execution.lab_runners.ssl.create_default_context", return_value=fake_ctx),
        ):
            tls_res = run_tls_config_check(target=tls_target, parameters={}, allowed_networks=["127.0.0.0/8"], timeout_seconds=5, max_output_bytes=4096)
        self.assertTrue(tls_res["success"])
        self.assertFalse(tls_res["diagnostics"]["cert_verified"])

    def test_broker_repeat_authorization_workflow_and_api(self):
        # Seed lab, authorized target, and active scope
        exp = database.format_utc(database.utc_now() + timedelta(hours=2))
        with database.get_connection(self.db_path) as conn:
            seed_default_agents(conn)
            seed_default_workflows(conn)
            lid = conn.execute("INSERT INTO labs (lab_uid, name, environment_type, status) VALUES ('lab-m6', 'Local Lab', 'isolated_docker', 'active')").lastrowid
            tid = conn.execute(
                "INSERT INTO lab_targets (lab_id, target_uid, name, software_name, software_version, target_type, host_identifier, port, protocol, permitted_ports_json, permitted_protocols_json, authorization_status, environment, status) VALUES (?, 'tgt-m6', 'MockLab', 'MockLab', '2.1', 'web_app', '127.0.0.1', ?, 'http', ?, ?, 'authorized', 'isolated_docker', 'active')",
                (lid, self.http_port, json.dumps([self.http_port]), json.dumps(["http"])),
            ).lastrowid
            sid = conn.execute(
                "INSERT INTO lab_scope (lab_id, target_id, permitted_actions, prohibited_actions, allowed_networks, approval_required, max_requests, expires_at) VALUES (?, ?, ?, ?, ?, 0, 20, ?)",
                (lid, tid, json.dumps(["http_header_check", "service_version_check"]), json.dumps(["destructive_exploit"]), json.dumps(["127.0.0.0/8"]), exp),
            ).lastrowid
            conn.commit()

        ks = KnowledgeService(vault_root=self.vault_root, db_path=self.db_path)
        rt = AgentRuntime(knowledge_service=ks, db_path=self.db_path)
        broker = ExecutionBroker(evidence_store=self.ev_store, research_executor=ResearchExecutor(enable_active=True))
        engine = WorkflowEngine(agent_runtime=rt, knowledge_service=ks, execution_broker=broker)

        # Full vulnerability research workflow executes real active HTTP check via ExecutionBroker!
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            wf = engine.create_run(
                conn,
                WorkflowRunCreateRequest(
                    workflow_id="vulnerability_research_initial",
                    objective="Inspect MockLab HTTP headers in isolated lab",
                    lab_id=lid, target_id=tid, scope_id=sid,
                    input_data={"planned_operation": "http_header_check"},
                ),
            )
            conn.commit()

        sched = WorkflowScheduler(engine, db_path=self.db_path)
        for _ in range(15):
            if sched.run_once() is None:
                break

        with database.get_connection(self.db_path) as conn:
            hist = engine.get_history(conn, wf["run_id"])
            ver_step = next(s for s in hist["steps"] if s["step_id"] == "controlled_verification_request")
            self.assertEqual(hist["run"]["state"], "completed")
            self.assertEqual(ver_step["output"]["verification_request_status"], "executed")
            first_exec_id = ver_step["output"]["execution_id"]

            # Repeat execution creates a new ID with provenance and comparison
            rep = broker.repeat_execution(conn, first_exec_id, idempotency_key="m6-repeat-1")
            self.assertNotEqual(rep["execution_id"], first_exec_id)
            self.assertEqual(rep["previous_execution_id"], first_exec_id)
            self.assertTrue(rep["comparison"]["status_code_match"])
            self.assertTrue(rep["comparison"]["body_sha256_match"])
            self.assertEqual(rep["verification"]["status"], "inconclusive")  # Never auto-confirmed!

            # Disabling target via status blocks repeat execution
            conn.execute("UPDATE lab_targets SET authorization_status = 'revoked' WHERE id = ?", (tid,))
            with self.assertRaises(ExecutionPolicyError):
                broker.repeat_execution(conn, first_exec_id, idempotency_key="m6-repeat-blocked")
            conn.commit()

    def test_target_patch_and_repeat_api_endpoints(self):
        orig_db, orig_broker = database.DB_PATH, main.execution_broker
        database.DB_PATH = self.db_path
        main.execution_broker = ExecutionBroker(evidence_store=self.ev_store, research_executor=ResearchExecutor(enable_active=True))
        port = _find_free_port()
        base = f"http://127.0.0.1:{port}"
        srv = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=port, log_level="error"))
        th = threading.Thread(target=srv.run, daemon=True)
        th.start()
        try:
            for _ in range(50):
                try:
                    if _http_json(base, "GET", "/health")[0] == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            hdrs = {"X-Operator-Token": OP_TOKEN}
            _, lab = _http_json(base, "POST", "/labs", {"name": "API M6", "environment_type": "isolated_docker", "network_identifier": "127.0.0.0/8"}, headers=hdrs)
            _, tgt = _http_json(base, "POST", f"/labs/{lab['id']}/targets", {
                "name": "LocalMock", "host_identifier": "127.0.0.1", "port": self.http_port, "protocol": "http",
                "permitted_ports": [self.http_port], "permitted_protocols": ["http"],
                "environment": "isolated_docker", "authorization_status": "authorized",
            }, headers=hdrs)
            exp = database.format_utc(database.utc_now() + timedelta(hours=1))
            _, scope = _http_json(base, "POST", f"/labs/{lab['id']}/scope", {
                "target_id": tgt["id"], "permitted_actions": ["http_header_check"],
                "allowed_networks": ["127.0.0.0/8"], "approval_required": False, "expires_at": exp,
            }, headers=hdrs)

            # Run real active check via POST /executions
            c1, ex1 = _http_json(base, "POST", "/executions", {
                "domain": "vulnerability_research", "operation": "http_header_check",
                "idempotency_key": "api-m6-1", "lab_id": lab["id"], "target_id": tgt["id"], "scope_id": scope["id"],
            }, headers=hdrs)
            self.assertEqual(c1, 200, ex1)
            self.assertEqual(ex1["result"]["status_code"], 200)

            # Repeat via POST /executions/{id}/repeat
            c2, ex2 = _http_json(base, "POST", f"/executions/{ex1['execution_id']}/repeat", {"idempotency_key": "api-m6-repeat-1"}, headers=hdrs)
            self.assertEqual(c2, 200, ex2)
            self.assertEqual(ex2["previous_execution_id"], ex1["execution_id"])
            self.assertTrue(ex2["comparison"]["body_sha256_match"])

            # PATCH /targets/{id} disables target -> subsequent repeat rejected
            c3, patched = _http_json(base, "PATCH", f"/targets/{tgt['id']}", {"status": "inactive"}, headers=hdrs)
            self.assertEqual(c3, 200)
            self.assertEqual(patched["status"], "inactive")
            c4, _ = _http_json(base, "POST", f"/executions/{ex1['execution_id']}/repeat", {"idempotency_key": "api-m6-repeat-2"}, headers=hdrs)
            self.assertEqual(c4, 403)
        finally:
            srv.should_exit = True
            th.join(timeout=5)
            main.execution_broker = orig_broker
            database.DB_PATH = orig_db


if __name__ == "__main__":
    unittest.main()
