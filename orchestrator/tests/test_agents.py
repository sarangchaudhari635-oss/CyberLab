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

from orchestrator import kill_switch
from orchestrator.app import database, main
from orchestrator.app.agents import (
    DEFAULT_AGENTS,
    AgentBudgetError,
    AgentKillSwitchError,
    AgentRunCreateRequest,
    AgentRuntime,
    AgentValidationError,
    MockProvider,
    OpenAIProvider,
    ProviderError,
    ProviderRequest,
    ProviderResponse,
    ToolCallProposal,
    get_agent,
    list_agents,
    seed_default_agents,
)
from orchestrator.app.agents.checkpoints import recover_interrupted_runs
from orchestrator.app.knowledge import KnowledgeService
from orchestrator.app.knowledge.models import KnowledgeCreateRequest

OP_TOKEN = "unit-test-agent-op-token"
WK_TOKEN = "unit-test-agent-wk-token"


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


class AgentCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.vault_root = Path(self.tmpdir.name) / "AI Ecosystem"
        self.vault_root.mkdir(parents=True)
        self.db_path = Path(self.tmpdir.name) / "agents.db"
        database.initialize_database(self.db_path)
        self.ks = KnowledgeService(vault_root=self.vault_root, db_path=self.db_path)
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "MAX_CONCURRENT_AGENTS": "1",
                "MAX_AGENT_ITERATIONS": "10",
                "MAX_EXECUTION_DURATION_SECONDS": "600",
                "MIN_FREE_DISK_GB": "1.0",
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.tmpdir.cleanup()

    def test_agent_registry_seeds_15_specialized_roles(self):
        with database.get_connection(self.db_path) as conn:
            seed_default_agents(conn)
            seed_default_agents(conn)
            all_agents = list_agents(conn)
            ctf = list_agents(conn, domain="ctf")
            vuln = list_agents(conn, domain="vulnerability_research")
            self.assertEqual(len(all_agents), len(DEFAULT_AGENTS))
            self.assertEqual(len(ctf), 8)
            self.assertEqual(len(vuln), 7)
            coord = get_agent(conn, "ctf_coordinator")
            self.assertEqual(coord["role"], "coordinator")

    def test_openai_provider_fails_closed_without_key_and_parses_mocked_response(self):
        p_missing = OpenAIProvider(api_key="")
        req = ProviderRequest(
            agent_id="ctf_coordinator",
            agent_role="coordinator",
            objective="Test",
            iteration=1,
            context_summary="ctx",
            allowed_tools=["search_knowledge"],
        )
        with self.assertRaises(ProviderError):
            p_missing.step(req)

        # Verify structured parsing without making any real network call.
        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def read(self):
                return json.dumps(
                    {
                        "model": "gpt-4.1-mini",
                        "usage": {"prompt_tokens": 50, "completion_tokens": 25},
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "decision": "complete",
                                            "reasoning_summary": "Done",
                                            "tool_calls": [],
                                            "final_output": {"ok": True},
                                        }
                                    )
                                }
                            }
                        ],
                    }
                ).encode("utf-8")

        p_ok = OpenAIProvider(api_key="test-key-never-sent")
        with mock.patch("orchestrator.app.agents.provider_openai.urlopen", return_value=_FakeResp()):
            resp = p_ok.step(req)
        self.assertEqual(resp.provider_name, "openai")
        self.assertEqual(resp.decision, "complete")
        self.assertEqual(resp.tokens_in + resp.tokens_out, 75)

    def test_ctf_mock_run_knowledge_retrieval_checkpoints_and_history_note(self):
        self.ks.create_record(
            KnowledgeCreateRequest(
                record_type="ctf_technique",
                title="XOR Analysis Technique",
                category="crypto",
                tags=["xor"],
                body="Compute Hamming distance.",
            )
        )
        rt = AgentRuntime(knowledge_service=self.ks, db_path=self.db_path)
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            run = rt.create_run(
                conn,
                AgentRunCreateRequest(
                    agent_id="ctf_crypto_analyst",
                    objective="Analyze XOR cipher technique",
                    provider="mock",
                    auto_execute=False,
                ),
            )
            self.assertEqual(run["state"], "queued")
            completed = rt.execute_run(conn, run["run_id"])
            history = rt.get_history(conn, run["run_id"])
            conn.commit()

        self.assertEqual(completed["state"], "completed")
        self.assertEqual(completed["current_iteration"], 2)
        self.assertGreater(completed["tokens_used"], 0)
        self.assertTrue(len(completed["knowledge_refs"]) >= 1)
        self.assertEqual(len(history["iterations"]), 2)
        self.assertTrue(len(history["checkpoints"]) >= 3)
        self.assertTrue(len(history["tool_calls"]) >= 1)
        self.assertFalse(completed["output"]["evidence_verified"])

        # History note written into AI Ecosystem vault
        exec_notes = self.ks.list_records(record_type="agent_execution")
        self.assertEqual(len(exec_notes), 1)

    def test_iteration_and_token_budgets_enforced(self):
        infinite_steps = [
            ProviderResponse("mock", "mock-v1", "continue", "keep going", tokens_in=10, tokens_out=10)
            for _ in range(10)
        ]
        rt = AgentRuntime(
            knowledge_service=self.ks,
            provider_factory=lambda _p, _m: MockProvider(scripted_steps=infinite_steps),
            db_path=self.db_path,
        )
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            run = rt.create_run(
                conn,
                AgentRunCreateRequest(
                    agent_id="ctf_coordinator",
                    objective="Test iteration cap",
                    max_iterations=2,
                    auto_execute=False,
                ),
            )
            ended = rt.execute_run(conn, run["run_id"])
            conn.commit()
        self.assertEqual(ended["state"], "budget_exhausted")
        self.assertEqual(ended["current_iteration"], 2)

        token_steps = [
            ProviderResponse("mock", "mock-v1", "continue", "big", tokens_in=120, tokens_out=120),
            ProviderResponse("mock", "mock-v1", "continue", "big", tokens_in=120, tokens_out=120),
        ]
        rt2 = AgentRuntime(
            knowledge_service=self.ks,
            provider_factory=lambda _p, _m: MockProvider(scripted_steps=token_steps),
            db_path=self.db_path,
        )
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            run2 = rt2.create_run(
                conn,
                AgentRunCreateRequest(
                    agent_id="ctf_coordinator",
                    objective="Test token cap",
                    max_iterations=5,
                    max_tokens=150,
                    auto_execute=False,
                ),
            )
            ended2 = rt2.execute_run(conn, run2["run_id"])
            conn.commit()
        self.assertEqual(ended2["state"], "budget_exhausted")
        self.assertEqual(ended2["current_iteration"], 1)

    def test_tool_authorization_scope_and_approval_enforcement(self):
        # Script an agent attempting an unauthorized tool, disallowed knowledge write, and scope check.
        steps = [
            ProviderResponse(
                "mock",
                "mock-v1",
                "continue",
                "Attempt disallowed shell tool and valid scope check",
                tool_calls=[
                    ToolCallProposal("arbitrary_shell_exec", {"cmd": "id"}),
                    ToolCallProposal("queue_static_analysis", {"operation": "shell"}),
                    ToolCallProposal("validate_scope", {"operation": "http_header_check"}),
                ],
                tokens_in=10,
                tokens_out=10,
            ),
            ProviderResponse(
                "mock",
                "mock-v1",
                "request_approval",
                "Sensitive test plan requires operator approval",
                tokens_in=10,
                tokens_out=10,
            ),
            ProviderResponse(
                "mock",
                "mock-v1",
                "complete",
                "Completed after approval",
                final_output={"note": "done"},
                tokens_in=10,
                tokens_out=10,
            ),
        ]
        provider = MockProvider(scripted_steps=steps)
        rt = AgentRuntime(
            knowledge_service=self.ks,
            provider_factory=lambda _p, _m: provider,
            db_path=self.db_path,
        )
        future = database.format_utc(database.utc_now() + timedelta(hours=2))
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            lid = conn.execute(
                "INSERT INTO labs (lab_uid, name, environment_type, status) VALUES ('lab-1', 'L', 'isolated_docker', 'active')"
            ).lastrowid
            tid = conn.execute(
                "INSERT INTO lab_targets (lab_id, target_uid, name, target_type, host_identifier, environment, status) VALUES (?, 'tgt-1', 'T', 'web_app', '172.31.0.5', 'isolated_docker', 'active')",
                (lid,),
            ).lastrowid
            sid = conn.execute(
                "INSERT INTO lab_scope (lab_id, target_id, permitted_actions, approval_required, max_requests, expires_at) VALUES (?, ?, ?, 1, 5, ?)",
                (lid, tid, json.dumps(["http_header_check"]), future),
            ).lastrowid

            run = rt.create_run(
                conn,
                AgentRunCreateRequest(
                    agent_id="vuln_research_coordinator",
                    objective="Assess lab target within scope",
                    lab_id=lid,
                    target_id=tid,
                    scope_id=sid,
                    auto_execute=False,
                ),
            )
            waiting = rt.execute_run(conn, run["run_id"])
            self.assertEqual(waiting["state"], "waiting_approval")

            # Cannot resume without approved record.
            with self.assertRaises(AgentValidationError):
                rt.resume_run(conn, run["run_id"], execute=True)

            # Check tool call audit trail: unauthorized tools denied, scope check denied approval_required.
            calls = [
                dict(r)
                for r in conn.execute(
                    "SELECT tool_name, authorized, status, output_json FROM agent_tool_calls WHERE run_id = ? ORDER BY id",
                    (run["run_id"],),
                ).fetchall()
            ]
            self.assertEqual(calls[0]["status"], "denied")
            self.assertEqual(calls[0]["authorized"], 0)
            self.assertEqual(calls[1]["status"], "denied")
            self.assertEqual(calls[1]["authorized"], 0)
            scope_out = json.loads(calls[2]["output_json"])
            self.assertFalse(scope_out["allowed"])
            self.assertEqual(scope_out["reason_code"], "approval_required")

            # Create approved record and resume to completion.
            aid = conn.execute(
                "INSERT INTO approvals (action_uid, lab_id, target_id, requested_operation, reason, status, approver, expires_at) VALUES ('apr-1', ?, ?, 'http_header_check', 'ok', 'approved', 'ops', ?)",
                (lid, tid, future),
            ).lastrowid
            done = rt.resume_run(conn, run["run_id"], approval_id=aid, execute=True)
            conn.commit()
        self.assertEqual(done["state"], "completed")

    def test_pause_resume_cancel_crash_recovery_and_kill_switch(self):
        rt = AgentRuntime(knowledge_service=self.ks, db_path=self.db_path)
        with database.get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            r1 = rt.create_run(
                conn,
                AgentRunCreateRequest(agent_id="ctf_coordinator", objective="Pause test", auto_execute=False),
            )
            paused = rt.pause_run(conn, r1["run_id"], reason="manual pause")
            self.assertEqual(paused["state"], "paused")

            # Simulate crash leaving run in 'running'
            conn.execute("UPDATE agent_runs SET state = 'running' WHERE run_id = ?", (r1["run_id"],))
            # Enforce max_concurrent_agents=1
            r2 = rt.create_run(
                conn,
                AgentRunCreateRequest(agent_id="ctf_coordinator", objective="Blocked slot", auto_execute=False),
            )
            with self.assertRaises(AgentBudgetError):
                rt.execute_run(conn, r2["run_id"])

            recovered = recover_interrupted_runs(conn)
            self.assertIn(r1["run_id"], recovered)
            self.assertEqual(rt.get_run(conn, r1["run_id"])["state"], "paused")

            cancelled = rt.cancel_run(conn, r2["run_id"], reason="no longer needed")
            self.assertEqual(cancelled["state"], "cancelled")

            # Kill switch blocks creating or resuming runs
            kill_switch.stop_system("halt", operator_id="ops", conn=conn)
            with self.assertRaises(AgentKillSwitchError):
                rt.create_run(conn, AgentRunCreateRequest(agent_id="ctf_coordinator", objective="Blocked"))
            with self.assertRaises(AgentKillSwitchError):
                rt.resume_run(conn, r1["run_id"], execute=True)
            conn.commit()


class AgentApiTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.vault_root = Path(self.tmpdir.name) / "AI Ecosystem"
        self.vault_root.mkdir(parents=True)
        self.db_path = Path(self.tmpdir.name) / "agent_api.db"

        self.orig_db = database.DB_PATH
        self.orig_ks = main.knowledge_service
        self.orig_rt = main.agent_runtime
        database.DB_PATH = self.db_path
        database.initialize_database(self.db_path)
        ks = KnowledgeService(vault_root=self.vault_root, db_path=self.db_path)
        main.knowledge_service = ks
        main.agent_runtime = AgentRuntime(knowledge_service=ks, db_path=self.db_path)

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "WORKER_API_TOKEN": WK_TOKEN,
                "WORKER_ID": "worker-1",
                "OPERATOR_API_TOKEN": OP_TOKEN,
                "OPERATOR_ID": "ops-admin",
                "MAX_CONCURRENT_AGENTS": "1",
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
                s, _ = _http_json(self.base_url, "GET", "/health")
                if s == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("Test uvicorn server did not start in time")

    def tearDown(self):
        self.server.should_exit = True
        self.thread.join(timeout=5)
        self.env_patch.stop()
        main.knowledge_service = self.orig_ks
        main.agent_runtime = self.orig_rt
        database.DB_PATH = self.orig_db
        self.tmpdir.cleanup()

    def _op(self):
        return {"X-Operator-Token": OP_TOKEN}

    def test_agent_endpoints_auth_run_controls_and_invalid_requests(self):
        # Registry read
        code, agents = _http_json(self.base_url, "GET", "/agents")
        self.assertEqual(code, 200)
        self.assertEqual(len(agents), 15)

        code, one = _http_json(self.base_url, "GET", "/agents/vuln_research_coordinator")
        self.assertEqual(code, 200)
        self.assertEqual(one["domain"], "vulnerability_research")

        # Unauthorized run creation rejected (401)
        for hdrs in ({}, {"X-Worker-Token": WK_TOKEN}):
            code, _ = _http_json(
                self.base_url,
                "POST",
                "/agents/runs",
                {"agent_id": "ctf_coordinator", "objective": "Unauth"},
                headers=hdrs,
            )
            self.assertEqual(code, 401)

        # Unknown agent & unsupported provider rejected
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/agents/runs",
            {"agent_id": "nonexistent_agent", "objective": "bad"},
            headers=self._op(),
        )
        self.assertEqual(code, 404)
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/agents/runs",
            {"agent_id": "ctf_coordinator", "objective": "bad", "provider": "unknown"},
            headers=self._op(),
        )
        self.assertEqual(code, 400)

        # Create & auto-execute mock run
        code, run = _http_json(
            self.base_url,
            "POST",
            "/agents/runs",
            {
                "agent_id": "ctf_coordinator",
                "objective": "Triage sample challenge metadata",
                "provider": "mock",
                "auto_execute": True,
            },
            headers=self._op(),
        )
        self.assertEqual(code, 200, run)
        self.assertEqual(run["state"], "completed")

        # List, get, and history
        code, runs = _http_json(self.base_url, "GET", "/agents/runs")
        self.assertEqual(code, 200)
        self.assertEqual(len(runs), 1)
        code, fetched = _http_json(self.base_url, "GET", f"/agents/runs/{run['run_id']}")
        self.assertEqual(code, 200)
        self.assertEqual(fetched["run_id"], run["run_id"])
        code, hist = _http_json(self.base_url, "GET", f"/agents/runs/{run['run_id']}/history")
        self.assertEqual(code, 200)
        self.assertEqual(len(hist["iterations"]), 2)

        # Pause/resume/cancel lifecycle on queued run
        code, q = _http_json(
            self.base_url,
            "POST",
            "/agents/runs",
            {"agent_id": "ctf_coordinator", "objective": "Lifecycle test", "auto_execute": False},
            headers=self._op(),
        )
        self.assertEqual(code, 200)
        code, p = _http_json(
            self.base_url, "POST", f"/agents/runs/{q['run_id']}/pause", {"reason": "hold"}, headers=self._op()
        )
        self.assertEqual(code, 200)
        self.assertEqual(p["state"], "paused")
        code, c = _http_json(
            self.base_url, "POST", f"/agents/runs/{q['run_id']}/cancel", {"reason": "stop"}, headers=self._op()
        )
        self.assertEqual(code, 200)
        self.assertEqual(c["state"], "cancelled")


if __name__ == "__main__":
    unittest.main()
