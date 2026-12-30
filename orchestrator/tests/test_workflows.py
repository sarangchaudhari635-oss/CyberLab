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
from orchestrator.app.agents import AgentRuntime, seed_default_agents
from orchestrator.app.knowledge import KnowledgeService
from orchestrator.app.knowledge.models import KnowledgeCreateRequest
from orchestrator.app.workflows import (
    DEFAULT_WORKFLOWS,
    WorkflowBudgetError,
    WorkflowEngine,
    WorkflowKillSwitchError,
    WorkflowRunCreateRequest,
    WorkflowScheduler,
    WorkflowValidationError,
    get_workflow,
    list_workflows,
    recover_expired_workflow_steps,
    seed_default_workflows,
)

OP_TOKEN = "unit-test-wf-op-token"
WK_TOKEN = "unit-test-wf-wk-token"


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


class WorkflowCoreAndDemoTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name) / "proj"
        self.root.mkdir(parents=True)
        self.vault_root = Path(self.tmpdir.name) / "AI Ecosystem"
        self.vault_root.mkdir(parents=True)
        self.db_path = Path(self.tmpdir.name) / "wf.db"
        database.initialize_database(self.db_path)
        self.ks = KnowledgeService(vault_root=self.vault_root, db_path=self.db_path)
        self.rt = AgentRuntime(knowledge_service=self.ks, db_path=self.db_path)
        self.engine = WorkflowEngine(agent_runtime=self.rt, knowledge_service=self.ks, max_active_runs=2)
        self.env_patch = mock.patch.dict(
            os.environ,
            {"MAX_CONCURRENT_AGENTS": "1", "MAX_AGENT_ITERATIONS": "10", "MIN_FREE_DISK_GB": "1.0"},
            clear=False,
        )
        self.env_patch.start()
        with database.get_connection(self.db_path) as conn:
            seed_default_agents(conn)
            seed_default_workflows(conn)
            conn.commit()

    def tearDown(self):
        self.env_patch.stop()
        self.tmpdir.cleanup()

    def _register_mock_challenge(self, name="xor_sample.txt", content=b"xor encrypted bytes") -> dict:
        src = Path(self.tmpdir.name) / name
        src.write_bytes(content)
        return challenge_intake.register_challenge(
            src, name="Demo Crypto Challenge", category="crypto", project_root=self.root, db_path=self.db_path
        )

    def _seed_lab_target_scope(self, *, approval_required: bool = True, permitted=None, expired: bool = False):
        exp = database.format_utc(database.utc_now() + timedelta(hours=-1 if expired else 2))
        with database.get_connection(self.db_path) as conn:
            lid = conn.execute(
                "INSERT INTO labs (lab_uid, name, environment_type, status) VALUES ('lab-demo01', 'Demo Lab', 'isolated_docker', 'active')"
            ).lastrowid
            tid = conn.execute(
                "INSERT INTO lab_targets (lab_id, target_uid, name, software_name, software_version, target_type, host_identifier, port, protocol, environment, status) VALUES (?, 'tgt-demo01', 'DemoApp', 'DemoApp', '1.0', 'web_app', '172.30.0.10', 8080, 'http', 'isolated_docker', 'active')",
                (lid,),
            ).lastrowid
            sid = conn.execute(
                "INSERT INTO lab_scope (lab_id, target_id, permitted_actions, prohibited_actions, approval_required, max_requests, expires_at) VALUES (?, ?, ?, ?, ?, 10, ?)",
                (lid, tid, json.dumps(permitted or ["http_header_check"]), json.dumps(["destructive_exploit"]), 1 if approval_required else 0, exp),
            ).lastrowid
            conn.commit()
        return lid, tid, sid

    def test_workflow_registry_seeds_all_9_templates(self):
        with database.get_connection(self.db_path) as conn:
            seed_default_workflows(conn)
            all_wfs = list_workflows(conn)
            self.assertEqual(len(all_wfs), len(DEFAULT_WORKFLOWS))
            self.assertEqual(len(list_workflows(conn, domain="ctf")), 5)
            self.assertEqual(len(list_workflows(conn, domain="vulnerability_research")), 4)
            wf = get_workflow(conn, "ctf_crypto_analysis")
            self.assertEqual(wf["domain"], "ctf")
            self.assertTrue(len(wf["steps"]) >= 7)

    def test_demo_a_ctf_workflow_end_to_end(self):
        chal = self._register_mock_challenge()
        self.ks.create_record(
            KnowledgeCreateRequest(
                record_type="ctf_technique",
                title="XOR Cipher Frequency Analysis",
                category="crypto",
                tags=["xor"],
                body="Score single-byte XOR candidates.",
            )
        )
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            wf = self.engine.create_run(
                conn,
                WorkflowRunCreateRequest(
                    workflow_id="ctf_crypto_analysis",
                    objective="Analyze XOR encrypted challenge file",
                    challenge_id=chal["id"],
                    provider="mock",
                ),
            )
            conn.commit()

        # Drive workflow via scheduler.run_once() until terminal state.
        sched = WorkflowScheduler(self.engine, db_path=self.db_path)
        for _ in range(15):
            if sched.run_once() is None:
                break

        with database.get_connection(self.db_path) as conn:
            hist = self.engine.get_history(conn, wf["run_id"])
            analysis_tasks = conn.execute("SELECT COUNT(*) FROM tasks WHERE challenge_id = ?", (chal["id"],)).fetchone()[0]
        final = hist["run"]
        self.assertEqual(final["state"], "completed")
        self.assertEqual(final["research_status"], "unsolved")  # Never invents a verified flag
        self.assertGreaterEqual(len(final["agent_run_refs"]), 2)
        self.assertGreaterEqual(len(final["knowledge_refs"]), 2)
        self.assertEqual(analysis_tasks, 1)
        self.assertTrue(all(s["state"] == "completed" for s in hist["steps"]))
        # Draft writeup exists and is explicitly unverified.
        writeups = self.ks.list_records(record_type="ctf_writeup")
        self.assertEqual(len(writeups), 1)
        self.assertEqual(writeups[0]["metadata"].get("verified_flag_status"), "unverified")

    def test_demo_b_research_workflow_approval_gate_and_resume(self):
        lid, tid, sid = self._seed_lab_target_scope(approval_required=True)
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            wf = self.engine.create_run(
                conn,
                WorkflowRunCreateRequest(
                    workflow_id="vulnerability_research_initial",
                    objective="Assess DemoApp HTTP header disclosure in isolated lab",
                    lab_id=lid,
                    target_id=tid,
                    scope_id=sid,
                    provider="mock",
                    input_data={"planned_operation": "http_header_check", "vulnerability_category": "Information Disclosure"},
                ),
            )
            conn.commit()

        sched = WorkflowScheduler(self.engine, db_path=self.db_path)
        for _ in range(15):
            if sched.run_once() is None:
                break

        with database.get_connection(self.db_path) as conn:
            mid = self.engine.get_run(conn, wf["run_id"])
            mid_steps = self.engine.get_steps(conn, wf["run_id"])
            hyps = conn.execute("SELECT status FROM research_hypotheses WHERE target_id = ?", (tid,)).fetchall()
            approvals = conn.execute("SELECT id, status FROM approvals WHERE target_id = ?", (tid,)).fetchall()
            # Resume without approving must fail deterministically.
            with self.assertRaises(WorkflowValidationError):
                self.engine.resume_run(conn, wf["run_id"], approval_id=approvals[0]["id"])

        self.assertEqual(mid["state"], "waiting_approval")
        self.assertEqual(len(hyps), 1)
        self.assertEqual(hyps[0]["status"], "proposed")
        self.assertEqual(approvals[0]["status"], "pending")
        approval_step = next(s for s in mid_steps if s["step_id"] == "approval_checkpoint")
        self.assertEqual(approval_step["state"], "waiting_approval")

        # Grant human approval and resume.
        future = database.format_utc(database.utc_now() + timedelta(hours=1))
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE approvals SET status = 'approved', approver = 'ops-admin', expires_at = ? WHERE id = ?",
                (future, approvals[0]["id"]),
            )
            self.engine.resume_run(conn, wf["run_id"], approval_id=approvals[0]["id"])
            conn.commit()

        for _ in range(15):
            if sched.run_once() is None:
                break

        with database.get_connection(self.db_path) as conn:
            done_hist = self.engine.get_history(conn, wf["run_id"])
            findings = conn.execute("SELECT COUNT(*) FROM research_findings").fetchone()[0]
        final = done_hist["run"]
        self.assertEqual(final["state"], "completed")
        self.assertEqual(final["research_status"], "inconclusive")  # Never auto-confirmed
        self.assertEqual(findings, 0)
        ver_step = next(s for s in done_hist["steps"] if s["step_id"] == "controlled_verification_request")
        self.assertFalse(ver_step["output"]["intrusive_execution_performed"])
        reports = self.ks.list_records(record_type="vuln_report")
        self.assertEqual(len(reports), 1)

    def test_scope_denied_halts_research_workflow(self):
        lid, tid, sid = self._seed_lab_target_scope(approval_required=False, expired=True)
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            wf = self.engine.create_run(
                conn,
                WorkflowRunCreateRequest(
                    workflow_id="vulnerability_test_planning",
                    objective="Expired scope check",
                    lab_id=lid,
                    target_id=tid,
                    scope_id=sid,
                    input_data={"planned_operation": "http_header_check"},
                ),
            )
            conn.commit()
        sched = WorkflowScheduler(self.engine, db_path=self.db_path)
        for _ in range(12):
            if sched.run_once() is None:
                break
        with database.get_connection(self.db_path) as conn:
            run = self.engine.get_run(conn, wf["run_id"])
        self.assertEqual(run["state"], "failed")
        self.assertIn("expired", (run["error"] or "").lower())

    def test_lease_recovery_duplicate_prevention_pause_cancel_kill_switch_and_budget(self):
        c1 = self._register_mock_challenge("c1.txt", b"one")
        c2 = self._register_mock_challenge("c2.txt", b"two")
        c3 = self._register_mock_challenge("c3.txt", b"three")
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            w1 = self.engine.create_run(conn, WorkflowRunCreateRequest(workflow_id="ctf_standard_analysis", objective="One", challenge_id=c1["id"]))
            w2 = self.engine.create_run(conn, WorkflowRunCreateRequest(workflow_id="ctf_standard_analysis", objective="Two", challenge_id=c2["id"]))
            # Budget cap: max_active_runs=2
            with self.assertRaises(WorkflowBudgetError):
                self.engine.create_run(conn, WorkflowRunCreateRequest(workflow_id="ctf_standard_analysis", objective="Three", challenge_id=c3["id"]))

            # Simulate claimed step with active lease -> second claim returns None (no duplicate exec).
            claimed = self.engine._find_next_eligible_step(conn, worker_id="sched-a")
            self.assertIsNotNone(claimed)
            self.assertIsNone(self.engine._find_next_eligible_step(conn, worker_id="sched-b"))

            # Simulate expired lease -> crash recovery requeues step.
            past = database.format_utc(database.utc_now() - timedelta(minutes=5))
            conn.execute("UPDATE workflow_steps SET lease_expires_at = ? WHERE id = ?", (past, claimed[1]["id"]))
            rec = recover_expired_workflow_steps(conn)
            self.assertEqual(len(rec), 1)
            self.assertEqual(rec[0]["action"], "requeued")

            # Pause, resume, cancel
            self.assertEqual(self.engine.pause_run(conn, w1["run_id"])["state"], "paused")
            self.assertEqual(self.engine.resume_run(conn, w1["run_id"])["state"], "queued")
            self.assertEqual(self.engine.cancel_run(conn, w2["run_id"])["state"], "cancelled")

            # Kill switch blocks tick and creation
            kill_switch.stop_system("halt", operator_id="ops", conn=conn)
            self.assertIsNone(self.engine.tick(conn))
            with self.assertRaises(WorkflowKillSwitchError):
                self.engine.create_run(conn, WorkflowRunCreateRequest(workflow_id="ctf_standard_analysis", objective="Blocked", challenge_id=c3["id"]))
            conn.commit()


class WorkflowApiTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name) / "proj"
        self.root.mkdir(parents=True)
        self.vault_root = Path(self.tmpdir.name) / "AI Ecosystem"
        self.vault_root.mkdir(parents=True)
        self.db_path = Path(self.tmpdir.name) / "wf_api.db"

        self.orig_db = database.DB_PATH
        self.orig_ks = main.knowledge_service
        self.orig_rt = main.agent_runtime
        self.orig_we = main.workflow_engine
        self.orig_ws = main.workflow_scheduler

        database.DB_PATH = self.db_path
        database.initialize_database(self.db_path)
        ks = KnowledgeService(vault_root=self.vault_root, db_path=self.db_path)
        rt = AgentRuntime(knowledge_service=ks, db_path=self.db_path)
        we = WorkflowEngine(agent_runtime=rt, knowledge_service=ks)
        main.knowledge_service = ks
        main.agent_runtime = rt
        main.workflow_engine = we
        main.workflow_scheduler = WorkflowScheduler(we, db_path=self.db_path, poll_interval_seconds=0.05)

        self.env_patch = mock.patch.dict(
            os.environ,
            {"WORKER_API_TOKEN": WK_TOKEN, "WORKER_ID": "w1", "OPERATOR_API_TOKEN": OP_TOKEN, "OPERATOR_ID": "ops", "MIN_FREE_DISK_GB": "1.0", "DISABLE_WORKFLOW_SCHEDULER": "0"},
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
        main.workflow_scheduler.stop()
        self.env_patch.stop()
        main.knowledge_service = self.orig_ks
        main.agent_runtime = self.orig_rt
        main.workflow_engine = self.orig_we
        main.workflow_scheduler = self.orig_ws
        database.DB_PATH = self.orig_db
        self.tmpdir.cleanup()

    def _op(self):
        return {"X-Operator-Token": OP_TOKEN}

    def test_workflow_api_auth_background_execution_and_controls(self):
        code, wfs = _http_json(self.base_url, "GET", "/workflows")
        self.assertEqual(code, 200)
        self.assertEqual(len(wfs), 9)

        code, wf_def = _http_json(self.base_url, "GET", "/workflows/ctf_standard_analysis")
        self.assertEqual(code, 200)
        self.assertEqual(wf_def["workflow_id"], "ctf_standard_analysis")

        # Unauthenticated rejected
        code, _ = _http_json(self.base_url, "POST", "/workflows/runs", {"workflow_id": "ctf_standard_analysis", "objective": "x", "challenge_id": 1})
        self.assertEqual(code, 401)

        # Register mock challenge
        src = Path(self.tmpdir.name) / "api_chal.txt"
        src.write_text("hello ctf", encoding="utf-8")
        chal = challenge_intake.register_challenge(src, name="API CTF", category="general", project_root=self.root, db_path=self.db_path)

        # Queue workflow (returns immediately as queued; background scheduler executes it)
        code, run = _http_json(
            self.base_url,
            "POST",
            "/workflows/runs",
            {"workflow_id": "ctf_standard_analysis", "objective": "Run standard triage", "challenge_id": chal["id"]},
            headers=self._op(),
        )
        self.assertEqual(code, 200, run)
        self.assertEqual(run["state"], "queued")

        # Wait for background scheduler to finish
        deadline = time.time() + 5.0
        final = run
        while time.time() < deadline:
            _, final = _http_json(self.base_url, "GET", f"/workflows/runs/{run['run_id']}")
            if final["state"] == "completed":
                break
            time.sleep(0.05)
        self.assertEqual(final["state"], "completed")

        code, steps = _http_json(self.base_url, "GET", f"/workflows/runs/{run['run_id']}/steps")
        self.assertEqual(code, 200)
        self.assertTrue(all(s["state"] == "completed" for s in steps))

        code, hist = _http_json(self.base_url, "GET", f"/workflows/runs/{run['run_id']}/history")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(hist["events"]), 10)

        code, all_runs = _http_json(self.base_url, "GET", "/workflows/runs")
        self.assertEqual(code, 200)
        self.assertEqual(len(all_runs), 1)


if __name__ == "__main__":
    unittest.main()
