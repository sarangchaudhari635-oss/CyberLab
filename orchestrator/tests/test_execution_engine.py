import hashlib
import json
import os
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

from orchestrator import challenge_intake, kill_switch
from orchestrator.app import database, main
from orchestrator.app.execution import (
    CTFExecutor,
    EvidenceStore,
    ExecutionBroker,
    ExecutionKillSwitchError,
    ExecutionPolicyError,
    ExecutionRequestInput,
    ExecutionValidationError,
    ResearchExecutor,
    compute_request_hash,
    recover_expired_executions,
)

OP_TOKEN = "unit-test-exec-op-token"
WK_TOKEN = "unit-test-exec-wk-token"


class _FakeDockerAdapter:
    CONTAINER_NAME = "ctf-worker"

    def __init__(self, diagnostics=None, success=True, error_category=None):
        self.diagnostics = diagnostics or {"file_description": "ASCII text", "file_size": 24}
        self.success = success
        self.error_category = error_category

    def _resp(self, op):
        return {"operation": op, "success": self.success, "container": "ctf-worker", "diagnostics": self.diagnostics, "error_category": self.error_category}

    def analyze_basic_inspection(self, *_a, **_k):
        return self._resp("challenge_basic_inspection")

    def analyze_string_extraction(self, *_a, **_k):
        return self._resp("challenge_string_extraction")

    def analyze_binary_analysis(self, *_a, **_k):
        return self._resp("challenge_binary_analysis")

    def analyze_image_analysis(self, *_a, **_k):
        return self._resp("challenge_image_analysis")

    def analyze_archive_inspection(self, *_a, **_k):
        return self._resp("challenge_archive_inspection")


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


class ExecutionBrokerCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name) / "proj"
        self.root.mkdir(parents=True)
        self.ev_root = self.root / "workspace" / "evidence"
        self.db_path = self.root / "exec.db"
        database.initialize_database(self.db_path)
        self.ev_store = EvidenceStore(evidence_root=self.ev_root)
        self.env_patch = mock.patch.dict(
            os.environ,
            {"MAX_DOCKER_WORKERS": "1", "MAX_EXECUTION_DURATION_SECONDS": "600", "DEFAULT_WORKER_MEMORY_GB": "2.0", "DEFAULT_WORKER_CPUS": "2.0", "MIN_FREE_DISK_GB": "1.0"},
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.tmpdir.cleanup()

    def _register_challenge(self, name="note.txt", content=b"sample"):
        src = Path(self.tmpdir.name) / name
        src.write_bytes(content)
        return challenge_intake.register_challenge(src, name=name, category="crypto", project_root=self.root, db_path=self.db_path)

    def _seed_research(self, *, approval_required=True, permitted=None, expired=False, host="172.30.0.10"):
        exp = database.format_utc(database.utc_now() + timedelta(hours=-1 if expired else 2))
        with database.get_connection(self.db_path) as conn:
            lid = conn.execute("INSERT INTO labs (lab_uid, name, environment_type, status) VALUES ('lab-e1', 'Lab', 'isolated_docker', 'active')").lastrowid
            tid = conn.execute(
                "INSERT INTO lab_targets (lab_id, target_uid, name, target_type, host_identifier, port, protocol, environment, status) VALUES (?, 'tgt-e1', 'App', 'web_app', ?, 8080, 'http', 'isolated_docker', 'active')",
                (lid, host),
            ).lastrowid
            sid = conn.execute(
                "INSERT INTO lab_scope (lab_id, target_id, permitted_actions, prohibited_actions, approval_required, max_requests, expires_at) VALUES (?, ?, ?, ?, ?, 10, ?)",
                (lid, tid, json.dumps(permitted or ["http_header_check", "input_validation_check"]), json.dumps(["destructive_exploit"]), 1 if approval_required else 0, exp),
            ).lastrowid
            hid = conn.execute(
                "INSERT INTO research_hypotheses (lab_id, target_id, hypothesis_title, vulnerability_category, description, status) VALUES (?, ?, 'Hyp', 'Information Disclosure', 'desc', 'proposed')",
                (lid, tid),
            ).lastrowid
            conn.commit()
        return lid, tid, sid, hid

    def test_ctf_candidate_vs_verified_flag_and_idempotency(self):
        chal = self._register_challenge("flag_chal.txt", b"CTF{example_flag_123}")
        flag_str = "CTF{example_flag_123}"
        flag_sha = hashlib.sha256(flag_str.encode("utf-8")).hexdigest()
        fake = _FakeDockerAdapter(diagnostics={"strings": [f"found {flag_str}"]})
        broker = ExecutionBroker(evidence_store=self.ev_store, ctf_executor=CTFExecutor(adapter=fake))

        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            # Without expected_flag_sha256 -> strictly classified as 'candidate'
            r1 = broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(
                    domain="ctf", operation="ctf_text_config_parse", idempotency_key="ctf-idem-1",
                    challenge_id=chal["id"], parameters={"relative_path": "flag_chal.txt", "min_length": 6},
                ),
            )
            self.assertEqual(r1["state"], "completed")
            self.assertEqual(r1["verification"]["status"], "candidate")

            # Duplicate idempotency key returns deduplicated record without re-executing
            dup = broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(
                    domain="ctf", operation="ctf_text_config_parse", idempotency_key="ctf-idem-1",
                    challenge_id=chal["id"], parameters={"relative_path": "flag_chal.txt", "min_length": 6},
                ),
            )
            self.assertTrue(dup["deduplicated"])
            self.assertEqual(dup["execution_id"], r1["execution_id"])

            # With matching expected_flag_sha256 -> deterministically 'confirmed'
            r2 = broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(
                    domain="ctf", operation="ctf_challenge_analysis", idempotency_key="ctf-idem-2",
                    challenge_id=chal["id"], parameters={"relative_path": "flag_chal.txt", "profile": "strings", "expected_flag_sha256": flag_sha},
                ),
            )
            self.assertEqual(r2["verification"]["status"], "confirmed")
            conn.commit()

    def test_ctf_timeout_and_forbidden_parameters_rejected(self):
        chal = self._register_challenge("t.txt", b"data")
        broker = ExecutionBroker(evidence_store=self.ev_store, ctf_executor=CTFExecutor(adapter=_FakeDockerAdapter(success=False, error_category="timeout")))
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            for bad_params in (
                {"relative_path": "t.txt", "cmd": "id"},
                {"relative_path": "../escape.txt"},
                {"relative_path": "t.txt", "container": "other"},
            ):
                with self.assertRaises(ExecutionValidationError):
                    broker.submit_and_optionally_execute(
                        conn,
                        ExecutionRequestInput(domain="ctf", operation="ctf_file_metadata", idempotency_key=f"bad-{abs(hash(str(bad_params)))}", challenge_id=chal["id"], parameters=bad_params),
                    )
            timed = broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(domain="ctf", operation="ctf_file_metadata", idempotency_key="ctf-timeout-1", challenge_id=chal["id"], parameters={"relative_path": "t.txt"}),
            )
            self.assertEqual(timed["state"], "timed_out")
            self.assertEqual(timed["verification"]["status"], "test_failed")
            conn.commit()

    def test_research_approval_parameter_binding_and_confirmation_gates(self):
        lid, tid, sid, hid = self._seed_research(approval_required=True)
        params_ok = {"path": "/search", "parameter_name": "q"}
        params_changed = {"path": "/admin", "parameter_name": "q"}
        req_hash = compute_request_hash(domain="vulnerability_research", operation="input_validation_check", challenge_id=None, lab_id=lid, target_id=tid, parameters=params_ok)
        future = database.format_utc(database.utc_now() + timedelta(hours=1))

        def _mock_runner(**_k):
            return {"success": True, "diagnostics": {"status": 200, "observed": "reflected_escaped"}, "verification_criteria_met": True, "reproducible": True}

        broker = ExecutionBroker(evidence_store=self.ev_store, research_executor=ResearchExecutor(runner=_mock_runner))

        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            # Missing approval rejected
            with self.assertRaises(ExecutionPolicyError):
                broker.submit_and_optionally_execute(
                    conn,
                    ExecutionRequestInput(domain="vulnerability_research", operation="input_validation_check", idempotency_key="res-noapr", lab_id=lid, target_id=tid, scope_id=sid, parameters=params_ok),
                )

            aid = conn.execute(
                "INSERT INTO approvals (action_uid, lab_id, target_id, requested_operation, reason, status, approver, expires_at, request_hash) VALUES ('apr-bound', ?, ?, 'input_validation_check', 'bound', 'approved', 'ops', ?, ?)",
                (lid, tid, future, req_hash),
            ).lastrowid

            # Changed parameter invalidates prior approval!
            with self.assertRaises(ExecutionPolicyError) as ctx:
                broker.submit_and_optionally_execute(
                    conn,
                    ExecutionRequestInput(domain="vulnerability_research", operation="input_validation_check", idempotency_key="res-changed", lab_id=lid, target_id=tid, scope_id=sid, approval_id=aid, hypothesis_id=hid, parameters=params_changed),
                )
            self.assertEqual(ctx.exception.reason_code, "approval_parameters_changed")

            # Exact parameters succeed and satisfy all confirmation criteria (linked to hypothesis).
            ok = broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(domain="vulnerability_research", operation="input_validation_check", idempotency_key="res-exact", lab_id=lid, target_id=tid, scope_id=sid, approval_id=aid, hypothesis_id=hid, parameters=params_ok),
            )
            self.assertEqual(ok["state"], "completed")
            self.assertEqual(ok["verification"]["status"], "confirmed")
            self.assertTrue(ok["verification"]["criteria_passed"])

            # Without hypothesis/finding link, cannot become confirmed (stays inconclusive).
            inc = broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(domain="vulnerability_research", operation="input_validation_check", idempotency_key="res-nolink", lab_id=lid, target_id=tid, scope_id=sid, approval_id=aid, hypothesis_id=None, parameters=params_ok),
            )
            self.assertEqual(inc["verification"]["status"], "inconclusive")
            conn.commit()

    def test_expired_scope_kill_switch_recovery_cancel_and_evidence_integrity(self):
        lid, tid, sid, hid = self._seed_research(approval_required=False, expired=True)
        chal = self._register_challenge("rec.txt", b"data")
        broker = ExecutionBroker(evidence_store=self.ev_store)
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            with self.assertRaises(ExecutionPolicyError):
                broker.submit_and_optionally_execute(
                    conn,
                    ExecutionRequestInput(domain="vulnerability_research", operation="http_header_check", idempotency_key="res-exp", lab_id=lid, target_id=tid, scope_id=sid),
                )

            # Queue CTF execution, simulate expired lease -> timed_out without duplicate retry.
            queued = broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(domain="ctf", operation="ctf_file_metadata", idempotency_key="exec-rec-1", challenge_id=chal["id"], parameters={"relative_path": "rec.txt"}, auto_execute=False),
            )
            past = database.format_utc(database.utc_now() - timedelta(minutes=5))
            conn.execute("UPDATE execution_requests SET state = 'running', lease_expires_at = ? WHERE execution_id = ?", (past, queued["execution_id"]))
            recovered = recover_expired_executions(conn)
            self.assertEqual(len(recovered), 1)
            self.assertEqual(broker.get_execution(conn, queued["execution_id"])["state"], "timed_out")

            # Cancel queued execution
            q2 = broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(domain="ctf", operation="ctf_file_metadata", idempotency_key="exec-can-1", challenge_id=chal["id"], parameters={"relative_path": "rec.txt"}, auto_execute=False),
            )
            self.assertEqual(broker.cancel_execution(conn, q2["execution_id"])["state"], "cancelled")

            # Kill switch rejects new execution
            kill_switch.stop_system("stop", operator_id="ops", conn=conn)
            with self.assertRaises(ExecutionKillSwitchError):
                broker.submit_and_optionally_execute(
                    conn,
                    ExecutionRequestInput(domain="ctf", operation="ctf_file_metadata", idempotency_key="exec-ks-1", challenge_id=chal["id"], parameters={"relative_path": "rec.txt"}),
                )
            kill_switch.resume_system(operator_id="ops", conn=conn)

            # Evidence integrity check detects missing file
            ev = self.ev_store.store_evidence(
                conn, execution_id=q2["execution_id"], workflow_run_id=None, domain="ctf",
                challenge_id=chal["id"], lab_id=None, target_id=None, evidence_category="file_metadata",
                collection_method="ctf_file_metadata", payload={"ok": True},
            )
            self.assertTrue(self.ev_store.verify_integrity(conn, ev["evidence_id"])["integrity_ok"])
            linked = self.ev_store.link_evidence(conn, ev["evidence_id"], hypothesis_id=hid)
            self.assertEqual(linked["hypothesis_id"], hid)
            ev_path = self.ev_root / q2["execution_id"] / f"{ev['evidence_id']}.json"
            os.chmod(ev_path, 0o644)
            ev_path.unlink()
            bad = self.ev_store.verify_integrity(conn, ev["evidence_id"])
            self.assertFalse(bad["integrity_ok"])
            self.assertEqual(bad["reason"], "artifact_missing")
            conn.commit()


class ExecutionApiTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name) / "proj"
        self.root.mkdir(parents=True)
        self.db_path = self.root / "exec_api.db"
        self.orig_db = database.DB_PATH
        self.orig_broker = main.execution_broker
        database.DB_PATH = self.db_path
        database.initialize_database(self.db_path)
        main.execution_broker = ExecutionBroker(
            evidence_store=EvidenceStore(evidence_root=self.root / "evidence"),
            ctf_executor=CTFExecutor(adapter=_FakeDockerAdapter()),
        )
        self.env_patch = mock.patch.dict(
            os.environ,
            {"WORKER_API_TOKEN": WK_TOKEN, "WORKER_ID": "w1", "OPERATOR_API_TOKEN": OP_TOKEN, "OPERATOR_ID": "ops", "MIN_FREE_DISK_GB": "1.0", "DISABLE_WORKFLOW_SCHEDULER": "1"},
            clear=False,
        )
        self.env_patch.start()
        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.server = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=self.port, log_level="error"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(50):
            try:
                if _http_json(self.base_url, "GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("Test uvicorn server did not start in time")

    def tearDown(self):
        self.server.should_exit = True
        self.thread.join(timeout=5)
        self.env_patch.stop()
        main.execution_broker = self.orig_broker
        database.DB_PATH = self.orig_db
        self.tmpdir.cleanup()

    def _op(self):
        return {"X-Operator-Token": OP_TOKEN}

    def test_all_execution_evidence_and_verification_endpoints(self):
        src = Path(self.tmpdir.name) / "api.bin"
        src.write_bytes(b"hello")
        chal = challenge_intake.register_challenge(src, name="API Exec", category="general", project_root=self.root, db_path=self.db_path)

        # Unauthenticated rejected
        code, _ = _http_json(self.base_url, "POST", "/executions", {"domain": "ctf", "operation": "ctf_file_metadata", "idempotency_key": "unauth-1", "challenge_id": chal["id"], "parameters": {"relative_path": "api.bin"}})
        self.assertEqual(code, 401)

        code, res = _http_json(
            self.base_url, "POST", "/executions",
            {"domain": "ctf", "operation": "ctf_file_metadata", "idempotency_key": "api-exec-1", "challenge_id": chal["id"], "parameters": {"relative_path": "api.bin"}},
            headers=self._op(),
        )
        self.assertEqual(code, 200, res)
        eid = res["execution_id"]
        ev_id = res["evidence"][0]["evidence_id"]
        ver_id = res["verification"]["verification_id"]

        self.assertEqual(_http_json(self.base_url, "GET", "/executions")[0], 200)
        self.assertEqual(_http_json(self.base_url, "GET", f"/executions/{eid}")[0], 200)
        self.assertEqual(_http_json(self.base_url, "GET", f"/executions/{eid}/evidence")[0], 200)
        self.assertEqual(_http_json(self.base_url, "GET", "/evidence")[0], 200)
        self.assertEqual(_http_json(self.base_url, "GET", f"/evidence/{ev_id}")[0], 200)
        code, vcheck = _http_json(self.base_url, "POST", f"/evidence/{ev_id}/verify-integrity", headers=self._op())
        self.assertEqual(code, 200)
        self.assertTrue(vcheck["integrity_ok"])
        code, ver = _http_json(self.base_url, "GET", f"/verifications/{ver_id}")
        self.assertEqual(code, 200)
        self.assertEqual(ver["status"], "test_passed")


if __name__ == "__main__":
    unittest.main()
