"""Persistent bounded runtime for autonomous CTF and vulnerability research agents."""

import json
import secrets
from pathlib import Path

from ...kill_switch import get_system_state, record_system_event
from ..database import format_utc, get_connection, utc_now
from ..knowledge import KnowledgeService
from ..knowledge.models import KnowledgeCreateRequest, KnowledgeLinkInput
from .budgets import check_agent_slot, check_run_budget, resolve_run_budgets
from .checkpoints import get_latest_checkpoint, list_checkpoints, recover_interrupted_runs, save_checkpoint
from .executor import execute_iteration
from .models import (
    TERMINAL_RUN_STATES,
    AgentBudgetError,
    AgentKillSwitchError,
    AgentNotFoundError,
    AgentRunCreateRequest,
    AgentValidationError,
    ProviderError,
    validate_run_id,
    validate_transition,
)
from .planner import build_agent_context
from .provider_base import LLMProvider
from .provider_mock import MockProvider
from .provider_openai import OpenAIProvider
from .registry import get_agent, seed_default_agents


def _decode_run_row(row) -> dict:
    data = dict(row)
    for col, key in (
        ("input_json", "input_data"),
        ("output_json", "output"),
        ("knowledge_refs_json", "knowledge_refs"),
        ("artifact_refs_json", "artifact_refs"),
    ):
        raw = data.pop(col, None)
        if raw is None:
            data[key] = None if key == "output" else ({} if key == "input_data" else [])
            continue
        try:
            data[key] = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            data[key] = None if key == "output" else ({} if key == "input_data" else [])
    return data


def _default_provider_factory(provider_name: str, model_name: str | None) -> LLMProvider:
    name = (provider_name or "mock").strip().lower()
    if name == "mock":
        return MockProvider()
    if name == "openai":
        return OpenAIProvider(model=model_name)
    raise AgentValidationError(f"Unsupported AI provider: {provider_name!r}")


class AgentRuntime:
    def __init__(
        self,
        *,
        knowledge_service: KnowledgeService | None = None,
        provider_factory=None,
        db_path: Path | None = None,
    ):
        self.knowledge_service = knowledge_service or KnowledgeService(db_path=db_path)
        self.provider_factory = provider_factory or _default_provider_factory
        self.db_path = db_path

    def _check_kill_switch(self, conn) -> None:
        has_sc = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_control'"
        ).fetchone()
        if has_sc is not None:
            state = get_system_state(conn=conn)
            if state["stopped"]:
                raise AgentKillSwitchError(
                    f"Global kill switch is active: {state['reason'] or 'stopped'}"
                )

    def create_run(self, conn, req: AgentRunCreateRequest, *, actor: str = "operator") -> dict:
        self._check_kill_switch(conn)
        agent_def = get_agent(conn, req.agent_id)
        provider_name = (req.provider or "mock").strip().lower()
        if provider_name not in {"mock", "openai"}:
            raise AgentValidationError(f"Unsupported AI provider: {req.provider!r}")

        if req.task_id is not None and conn.execute("SELECT 1 FROM tasks WHERE id = ?", (req.task_id,)).fetchone() is None:
            raise AgentNotFoundError(f"Task {req.task_id} not found")
        if req.challenge_id is not None and conn.execute("SELECT 1 FROM challenges WHERE id = ?", (req.challenge_id,)).fetchone() is None:
            raise AgentNotFoundError(f"Challenge {req.challenge_id} not found")
        if req.lab_id is not None and conn.execute("SELECT 1 FROM labs WHERE id = ?", (req.lab_id,)).fetchone() is None:
            raise AgentNotFoundError(f"Lab {req.lab_id} not found")
        if req.target_id is not None:
            trow = conn.execute("SELECT id, lab_id FROM lab_targets WHERE id = ?", (req.target_id,)).fetchone()
            if trow is None:
                raise AgentNotFoundError(f"Target {req.target_id} not found")
            if req.lab_id is not None and trow["lab_id"] != req.lab_id:
                raise AgentValidationError("Target does not belong to specified lab")

        budgets = resolve_run_budgets(
            agent_def,
            requested_iterations=req.max_iterations,
            requested_duration=req.max_duration_seconds,
            requested_tokens=req.max_tokens,
        )
        default_model = (
            agent_def["provider_config"].get("default_model", "mock-deterministic-v1")
            if provider_name == "mock"
            else "gpt-4.1-mini"
        )
        model_name = (req.model or default_model).strip()
        run_id = f"run-{secrets.token_hex(6)}"
        now_str = format_utc(utc_now())

        conn.execute(
            """INSERT INTO agent_runs (
                   run_id, agent_id, task_id, challenge_id, lab_id, target_id,
                   scope_id, approval_id, objective, input_json, state,
                   current_iteration, max_iterations, max_duration_seconds,
                   max_tokens, tokens_used, provider_name, model_name,
                   created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 0, ?, ?, ?, 0, ?, ?, ?, ?)""",
            (
                run_id, agent_def["agent_id"], req.task_id, req.challenge_id,
                req.lab_id, req.target_id, req.scope_id, req.approval_id,
                req.objective.strip(), json.dumps(req.input_data),
                budgets["max_iterations"], budgets["max_duration_seconds"],
                budgets["max_tokens"], provider_name, model_name, now_str, now_str,
            ),
        )
        save_checkpoint(
            conn,
            run_id=run_id,
            iteration_number=0,
            state="queued",
            payload={"objective": req.objective.strip(), "agent_id": agent_def["agent_id"], "tool_results": []},
        )
        record_system_event(conn, "agent_run_created", actor, f"Created agent run {run_id} ({agent_def['agent_id']})")
        return self.get_run(conn, run_id)

    def get_run(self, conn, run_id: str) -> dict:
        rid = validate_run_id(run_id)
        row = conn.execute("SELECT * FROM agent_runs WHERE run_id = ?", (rid,)).fetchone()
        if row is None:
            raise AgentNotFoundError(f"Agent run not found: {rid}")
        return _decode_run_row(row)

    def list_runs(self, conn, *, state: str | None = None, agent_id: str | None = None, limit: int = 50) -> list[dict]:
        clauses: list[str] = []
        params: list = []
        if state:
            clauses.append("state = ?")
            params.append(state.strip().lower())
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id.strip().lower())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = conn.execute(
            f"SELECT * FROM agent_runs {where_sql} ORDER BY created_at DESC, run_id DESC LIMIT ?",
            tuple(params),
        ).fetchall()
        return [_decode_run_row(r) for r in rows]

    def get_history(self, conn, run_id: str) -> dict:
        run = self.get_run(conn, run_id)
        rid = run["run_id"]
        iters = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM agent_iterations WHERE run_id = ? ORDER BY iteration_number",
                (rid,),
            ).fetchall()
        ]
        tool_calls = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM agent_tool_calls WHERE run_id = ? ORDER BY id",
                (rid,),
            ).fetchall()
        ]
        checkpoints = list_checkpoints(conn, rid)
        return {
            "run": run,
            "iterations": iters,
            "tool_calls": tool_calls,
            "checkpoints": checkpoints,
        }

    def _record_execution_knowledge(self, conn, run: dict, final_state: str) -> None:
        """Persist a summary record in `AI Ecosystem/History/` on terminal outcome."""
        try:
            self._check_kill_switch(conn)
        except AgentKillSwitchError:
            return
        links: list[KnowledgeLinkInput] = []
        if run.get("task_id"):
            links.append(KnowledgeLinkInput(target_type="task", target_id=str(run["task_id"]), relation="produced_by"))
        if run.get("challenge_id"):
            links.append(KnowledgeLinkInput(target_type="challenge", target_id=str(run["challenge_id"]), relation="relates_to"))
        if run.get("target_id"):
            links.append(KnowledgeLinkInput(target_type="target", target_id=str(run["target_id"]), relation="targets"))
        status_map = {
            "completed": "completed",
            "failed": "failed",
            "cancelled": "archived",
            "budget_exhausted": "blocked",
        }
        body = (
            f"## Execution Summary\n\n"
            f"- Run ID: `{run['run_id']}`\n"
            f"- Agent: `{run['agent_id']}`\n"
            f"- Objective: {run['objective']}\n"
            f"- Provider: `{run['provider_name']}` / `{run['model_name']}`\n"
            f"- Iterations: {run['current_iteration']} / {run['max_iterations']}\n"
            f"- Tokens used: {run['tokens_used']} / {run['max_tokens']}\n"
            f"- Final state: `{final_state}`\n"
            f"- Knowledge retrieved: {', '.join(run.get('knowledge_refs') or []) or 'none'}\n"
            f"- Error: {run.get('error') or 'none'}\n"
        )
        try:
            self.knowledge_service.create_record(
                KnowledgeCreateRequest(
                    record_type="agent_execution",
                    title=f"Run {run['run_id']} ({run['agent_id']})",
                    status=status_map.get(final_state, "archived"),
                    tags=["agent-execution", run["agent_id"].replace("_", "-")],
                    metadata={
                        "execution_id": run["run_id"],
                        "task_id": run.get("task_id"),
                        "completion_status": final_state,
                    },
                    body=body,
                    links=links,
                ),
                conn=conn,
                check_kill_switch=False,
            )
        except Exception:
            # Never fail a completed agent run if optional history note creation encounters a conflict/disk warning.
            pass

    def execute_run(self, conn, run_id: str, *, actor: str = "operator") -> dict:
        """Execute a bounded run loop until complete, paused, approval, or budget hit."""
        run = self.get_run(conn, run_id)
        if run["state"] in TERMINAL_RUN_STATES:
            raise AgentValidationError(f"Cannot execute terminal run in state '{run['state']}'")
        if run["state"] == "waiting_approval":
            raise AgentValidationError("Run is waiting for human approval; resume with approval_id")

        self._check_kill_switch(conn)
        check_agent_slot(conn, exclude_run_id=run_id)
        agent_def = get_agent(conn, run["agent_id"])
        provider = self.provider_factory(run["provider_name"], run["model_name"])

        now_str = format_utc(utc_now())
        if not run.get("started_at"):
            run["started_at"] = now_str

        # Transition to planning & build bounded knowledge context.
        if run["state"] in {"queued", "paused"}:
            validate_transition(run["state"], "planning")
            conn.execute(
                "UPDATE agent_runs SET state = 'planning', started_at = ?, updated_at = ? WHERE run_id = ?",
                (run["started_at"], now_str, run_id),
            )
            run["state"] = "planning"

        context_summary, knowledge_refs = build_agent_context(
            conn,
            agent_def=agent_def,
            run=run,
            knowledge_service=self.knowledge_service,
        )
        merged_refs = list(dict.fromkeys([*(run.get("knowledge_refs") or []), *knowledge_refs]))
        conn.execute(
            "UPDATE agent_runs SET knowledge_refs_json = ?, state = 'running', updated_at = ? WHERE run_id = ?",
            (json.dumps(merged_refs), format_utc(utc_now()), run_id),
        )
        run["knowledge_refs"] = merged_refs
        run["state"] = "running"

        latest_cp = get_latest_checkpoint(conn, run_id)
        tool_results: list[dict] = (
            list(latest_cp["checkpoint"].get("tool_results") or []) if latest_cp else []
        )

        final_state = "running"
        final_output = None
        error_msg = None

        while True:
            # 1. Cooperative kill-switch check before every iteration.
            try:
                self._check_kill_switch(conn)
            except AgentKillSwitchError as exc:
                final_state = "paused"
                error_msg = str(exc)
                break

            # 2. Check for external pause/cancel request persisted in DB.
            db_state = conn.execute(
                "SELECT state FROM agent_runs WHERE run_id = ?", (run_id,)
            ).fetchone()["state"]
            if db_state in {"paused", "cancelled"}:
                final_state = db_state
                break

            # 3. Enforce iteration, duration, and token budgets.
            try:
                check_run_budget(run)
            except AgentBudgetError as exc:
                final_state = "budget_exhausted"
                error_msg = str(exc)
                break

            next_iter = int(run["current_iteration"]) + 1
            try:
                response, outcomes = execute_iteration(
                    conn,
                    provider=provider,
                    agent_def=agent_def,
                    run=run,
                    iteration_number=next_iter,
                    context_summary=context_summary,
                    previous_results=tool_results,
                    knowledge_service=self.knowledge_service,
                )
            except ProviderError as exc:
                final_state = "failed"
                error_msg = str(exc)
                break

            run["current_iteration"] = next_iter
            run["tokens_used"] = int(run["tokens_used"]) + response.tokens_in + response.tokens_out
            tool_results.extend(outcomes)

            conn.execute(
                """UPDATE agent_runs
                   SET current_iteration = ?, tokens_used = ?, updated_at = ?
                   WHERE run_id = ?""",
                (run["current_iteration"], run["tokens_used"], format_utc(utc_now()), run_id),
            )
            save_checkpoint(
                conn,
                run_id=run_id,
                iteration_number=next_iter,
                state="running",
                payload={
                    "decision": response.decision,
                    "reasoning_summary": response.reasoning_summary,
                    "tool_results": tool_results[-10:],
                },
            )

            if response.decision == "complete":
                final_state = "completed"
                final_output = response.final_output or {"summary": response.reasoning_summary}
                break
            if response.decision == "request_approval":
                final_state = "waiting_approval"
                final_output = {"reason": response.reasoning_summary}
                break
            if response.decision == "fail":
                final_state = "failed"
                error_msg = response.reasoning_summary or "Provider requested failure state"
                break

        end_str = format_utc(utc_now())
        finished_at = end_str if final_state in TERMINAL_RUN_STATES else None
        conn.execute(
            """UPDATE agent_runs
               SET state = ?,
                   output_json = COALESCE(?, output_json),
                   error = ?,
                   finished_at = ?,
                   updated_at = ?
               WHERE run_id = ?""",
            (
                final_state,
                json.dumps(final_output) if final_output is not None else None,
                error_msg,
                finished_at,
                end_str,
                run_id,
            ),
        )
        save_checkpoint(
            conn,
            run_id=run_id,
            iteration_number=int(run["current_iteration"]),
            state=final_state,
            payload={"error": error_msg, "tool_results": tool_results[-10:]},
        )
        record_system_event(
            conn,
            f"agent_run_{final_state}",
            actor,
            f"Agent run {run_id} ended iteration {run['current_iteration']} in state={final_state}",
        )
        updated = self.get_run(conn, run_id)
        if final_state in TERMINAL_RUN_STATES:
            self._record_execution_knowledge(conn, updated, final_state)
        return updated

    def pause_run(self, conn, run_id: str, *, reason: str | None = None, actor: str = "operator") -> dict:
        run = self.get_run(conn, run_id)
        validate_transition(run["state"], "paused")
        now_str = format_utc(utc_now())
        conn.execute(
            "UPDATE agent_runs SET state = 'paused', error = ?, updated_at = ? WHERE run_id = ?",
            (reason, now_str, run_id),
        )
        save_checkpoint(
            conn,
            run_id=run_id,
            iteration_number=int(run["current_iteration"]),
            state="paused",
            payload={"reason": reason or "operator_paused"},
        )
        record_system_event(conn, "agent_run_paused", actor, f"Paused agent run {run_id}")
        return self.get_run(conn, run_id)

    def resume_run(
        self,
        conn,
        run_id: str,
        *,
        approval_id: int | None = None,
        execute: bool = True,
        actor: str = "operator",
    ) -> dict:
        self._check_kill_switch(conn)
        run = self.get_run(conn, run_id)
        if run["state"] == "waiting_approval":
            if approval_id is not None:
                arow = conn.execute(
                    "SELECT id, status FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
                if arow is None or arow["status"] != "approved":
                    raise AgentValidationError("Approval record must exist and have status='approved'")
                conn.execute("UPDATE agent_runs SET approval_id = ? WHERE run_id = ?", (approval_id, run_id))
            elif not run.get("approval_id"):
                raise AgentValidationError("approval_id is required to resume a run waiting for approval")
            validate_transition(run["state"], "running")
            conn.execute(
                "UPDATE agent_runs SET state = 'running', error = NULL, updated_at = ? WHERE run_id = ?",
                (format_utc(utc_now()), run_id),
            )
        elif run["state"] == "paused":
            validate_transition(run["state"], "running")
            conn.execute(
                "UPDATE agent_runs SET state = 'running', error = NULL, updated_at = ? WHERE run_id = ?",
                (format_utc(utc_now()), run_id),
            )
        else:
            raise AgentValidationError(f"Run in state '{run['state']}' cannot be resumed")

        record_system_event(conn, "agent_run_resumed", actor, f"Resumed agent run {run_id}")
        if execute:
            return self.execute_run(conn, run_id, actor=actor)
        return self.get_run(conn, run_id)

    def cancel_run(self, conn, run_id: str, *, reason: str | None = None, actor: str = "operator") -> dict:
        run = self.get_run(conn, run_id)
        validate_transition(run["state"], "cancelled")
        now_str = format_utc(utc_now())
        conn.execute(
            """UPDATE agent_runs
               SET state = 'cancelled', error = ?, finished_at = ?, updated_at = ?
               WHERE run_id = ?""",
            (reason or "Cancelled by operator", now_str, now_str, run_id),
        )
        save_checkpoint(
            conn,
            run_id=run_id,
            iteration_number=int(run["current_iteration"]),
            state="cancelled",
            payload={"reason": reason or "operator_cancelled"},
        )
        record_system_event(conn, "agent_run_cancelled", actor, f"Cancelled agent run {run_id}")
        return self.get_run(conn, run_id)

    def recover_crashed_runs(self, conn) -> list[str]:
        seed_default_agents(conn)
        return recover_interrupted_runs(conn)
