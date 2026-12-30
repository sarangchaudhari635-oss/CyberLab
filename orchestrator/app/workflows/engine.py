"""Persistent workflow lifecycle engine (creation, pause, resume, cancel, step claiming)."""

from datetime import timedelta
import json
import secrets

from ...kill_switch import get_system_state, record_system_event
from ...scope_engine import validate_scope_request
from ..agents import AgentRuntime
from ..database import format_utc, utc_now
from ..knowledge import KnowledgeService
from .models import (
    DEFAULT_STEP_LEASE_SECONDS,
    MAX_ACTIVE_WORKFLOW_RUNS_DEFAULT,
    MAX_WORKFLOW_STEPS_DEFAULT,
    TERMINAL_WORKFLOW_STATES,
    WorkflowBudgetError,
    WorkflowKillSwitchError,
    WorkflowNotFoundError,
    WorkflowRunCreateRequest,
    WorkflowValidationError,
    validate_workflow_run_id,
)
from .recovery import recover_expired_workflow_steps
from .registry import get_workflow, seed_default_workflows
from .state_machine import record_workflow_event, transition_workflow
from .step_executor import ApprovalRequiredSignal, ScopeDeniedSignal, WorkflowStepExecutor


def _decode_run(row) -> dict:
    data = dict(row)
    for col, key in (
        ("input_json", "input_data"),
        ("budget_json", "budget"),
        ("agent_run_refs_json", "agent_run_refs"),
        ("approval_refs_json", "approval_refs"),
        ("artifact_refs_json", "artifact_refs"),
        ("knowledge_refs_json", "knowledge_refs"),
    ):
        raw = data.pop(col, None)
        try:
            data[key] = json.loads(raw) if raw else ({} if key in {"input_data", "budget"} else [])
        except (TypeError, json.JSONDecodeError):
            data[key] = {} if key in {"input_data", "budget"} else []
    return data


def _decode_step(row) -> dict:
    data = dict(row)
    data["approval_required"] = bool(data.get("approval_required"))
    for col, key in (
        ("depends_on_json", "depends_on"),
        ("input_json", "input_data"),
        ("output_json", "output"),
    ):
        raw = data.pop(col, None)
        if raw is None:
            data[key] = None if key == "output" else ([] if key == "depends_on" else {})
            continue
        try:
            data[key] = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            data[key] = None if key == "output" else ([] if key == "depends_on" else {})
    return data


class WorkflowEngine:
    def __init__(
        self,
        *,
        agent_runtime: AgentRuntime,
        knowledge_service: KnowledgeService,
        execution_broker=None,
        max_active_runs: int = MAX_ACTIVE_WORKFLOW_RUNS_DEFAULT,
        step_lease_seconds: int = DEFAULT_STEP_LEASE_SECONDS,
    ):
        self.agent_runtime = agent_runtime
        self.knowledge_service = knowledge_service
        self.execution_broker = execution_broker
        self.step_executor = WorkflowStepExecutor(
            agent_runtime=agent_runtime,
            knowledge_service=knowledge_service,
            execution_broker=execution_broker,
        )
        self.max_active_runs = max(1, max_active_runs)
        self.step_lease_seconds = max(10, step_lease_seconds)

    def _check_kill_switch(self, conn) -> None:
        has_sc = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_control'"
        ).fetchone()
        if has_sc is not None:
            st = get_system_state(conn=conn)
            if st["stopped"]:
                raise WorkflowKillSwitchError(
                    f"Global kill switch is active: {st['reason'] or 'stopped'}"
                )

    def create_run(self, conn, req: WorkflowRunCreateRequest, *, actor: str = "operator") -> dict:
        self._check_kill_switch(conn)
        wf_def = get_workflow(conn, req.workflow_id)
        if req.provider.strip().lower() not in {"mock", "openai"}:
            raise WorkflowValidationError(f"Unsupported provider: {req.provider!r}")

        active_count = conn.execute(
            "SELECT COUNT(*) FROM workflow_runs WHERE state IN ('queued', 'running')"
        ).fetchone()[0]
        if active_count >= self.max_active_runs:
            raise WorkflowBudgetError(
                f"Maximum active workflow runs reached ({active_count}/{self.max_active_runs})"
            )

        steps = wf_def["steps"]
        if len(steps) > MAX_WORKFLOW_STEPS_DEFAULT:
            raise WorkflowBudgetError(f"Workflow exceeds max steps ({MAX_WORKFLOW_STEPS_DEFAULT})")

        if wf_def["domain"] == "ctf":
            if req.challenge_id is None:
                raise WorkflowValidationError("CTF workflows require challenge_id")
            crow = conn.execute("SELECT id, status FROM challenges WHERE id = ?", (req.challenge_id,)).fetchone()
            if crow is None:
                raise WorkflowNotFoundError(f"Challenge {req.challenge_id} not found")
            if crow["status"] == "rejected":
                raise WorkflowValidationError("Cannot run workflow on a rejected challenge")
            research_status = "analysis_in_progress"
        else:
            if req.lab_id is None or req.target_id is None:
                raise WorkflowValidationError("Research workflows require lab_id and target_id")
            lrow = conn.execute("SELECT id, status FROM labs WHERE id = ?", (req.lab_id,)).fetchone()
            if lrow is None:
                raise WorkflowNotFoundError(f"Lab {req.lab_id} not found")
            if lrow["status"] != "active":
                raise WorkflowValidationError("Lab is not active")
            trow = conn.execute("SELECT id, lab_id, status FROM lab_targets WHERE id = ?", (req.target_id,)).fetchone()
            if trow is None:
                raise WorkflowNotFoundError(f"Target {req.target_id} not found")
            if trow["lab_id"] != req.lab_id:
                raise WorkflowValidationError("Target does not belong to specified lab")
            if trow["status"] != "active":
                raise WorkflowValidationError("Target is not active")
            if req.scope_id is not None:
                srow = conn.execute("SELECT id, lab_id FROM lab_scope WHERE id = ?", (req.scope_id,)).fetchone()
                if srow is None:
                    raise WorkflowNotFoundError(f"Scope {req.scope_id} not found")
                if srow["lab_id"] != req.lab_id:
                    raise WorkflowValidationError("Scope does not belong to specified lab")
            research_status = "proposed"

        default_b = wf_def.get("default_budget") or {}
        budget = {
            "max_steps": int(default_b.get("max_steps", len(steps))),
            "max_agent_iterations": req.max_agent_iterations or int(default_b.get("max_agent_iterations", 4)),
            "max_duration_seconds": req.max_duration_seconds or int(default_b.get("max_duration_seconds", 600)),
        }

        run_id = f"wf-{secrets.token_hex(6)}"
        now_str = format_utc(utc_now())
        conn.execute(
            """INSERT INTO workflow_runs (
                   run_id, workflow_id, workflow_version, domain, objective,
                   research_status, state, current_step, task_id, challenge_id,
                   lab_id, target_id, scope_id, provider_name, model_name,
                   input_json, budget_json, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                run_id, wf_def["workflow_id"], wf_def["version"], wf_def["domain"],
                req.objective.strip(), research_status,
                steps[0]["step_id"] if steps else None,
                req.task_id, req.challenge_id, req.lab_id, req.target_id, req.scope_id,
                req.provider.strip().lower(), req.model,
                json.dumps(req.input_data), json.dumps(budget), now_str, now_str,
            ),
        )

        for idx, s in enumerate(steps):
            step_input = {"analysis_profile": s.get("analysis_profile")} if s.get("analysis_profile") else {}
            conn.execute(
                """INSERT INTO workflow_steps (
                       run_id, step_id, step_order, step_type, agent_id,
                       depends_on_json, approval_required, state, max_retries,
                       timeout_seconds, input_json, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)""",
                (
                    run_id, s["step_id"], idx, s["step_type"], s.get("agent_id"),
                    json.dumps(s.get("depends_on") or []),
                    1 if s.get("approval_required") else 0,
                    int(s.get("max_retries", 2)),
                    int(s.get("timeout_seconds", 120)),
                    json.dumps(step_input),
                    now_str, now_str,
                ),
            )

        record_workflow_event(
            conn, run_id=run_id, event="workflow_created", from_state=None, to_state="queued",
            details=f"Created {wf_def['workflow_id']} v{wf_def['version']} with {len(steps)} step(s)",
        )
        record_system_event(conn, "workflow_run_created", actor, f"Created workflow run {run_id} ({wf_def['workflow_id']})")
        return self.get_run(conn, run_id)

    def get_run(self, conn, run_id: str) -> dict:
        rid = validate_workflow_run_id(run_id)
        row = conn.execute("SELECT * FROM workflow_runs WHERE run_id = ?", (rid,)).fetchone()
        if row is None:
            raise WorkflowNotFoundError(f"Workflow run not found: {rid}")
        return _decode_run(row)

    def list_runs(self, conn, *, state: str | None = None, domain: str | None = None, limit: int = 50) -> list[dict]:
        clauses: list[str] = []
        params: list = []
        if state:
            clauses.append("state = ?")
            params.append(state.strip().lower())
        if domain:
            clauses.append("domain = ?")
            params.append(domain.strip().lower())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = conn.execute(
            f"SELECT * FROM workflow_runs {where_sql} ORDER BY created_at DESC, run_id DESC LIMIT ?",
            tuple(params),
        ).fetchall()
        return [_decode_run(r) for r in rows]

    def get_steps(self, conn, run_id: str) -> list[dict]:
        rid = validate_workflow_run_id(run_id)
        self.get_run(conn, rid)
        rows = conn.execute(
            "SELECT * FROM workflow_steps WHERE run_id = ? ORDER BY step_order",
            (rid,),
        ).fetchall()
        return [_decode_step(r) for r in rows]

    def get_history(self, conn, run_id: str) -> dict:
        run = self.get_run(conn, run_id)
        steps = self.get_steps(conn, run["run_id"])
        events = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM workflow_events WHERE run_id = ? ORDER BY id",
                (run["run_id"],),
            ).fetchall()
        ]
        return {"run": run, "steps": steps, "events": events}

    def pause_run(self, conn, run_id: str, *, reason: str | None = None, actor: str = "operator") -> dict:
        run = self.get_run(conn, run_id)
        transition_workflow(
            conn, run_id=run["run_id"], current_state=run["state"], new_state="paused",
            event="workflow_paused", details=reason or "Paused by operator",
        )
        record_system_event(conn, "workflow_run_paused", actor, f"Paused workflow {run['run_id']}")
        return self.get_run(conn, run["run_id"])

    def cancel_run(self, conn, run_id: str, *, reason: str | None = None, actor: str = "operator") -> dict:
        run = self.get_run(conn, run_id)
        transition_workflow(
            conn, run_id=run["run_id"], current_state=run["state"], new_state="cancelled",
            event="workflow_cancelled", details=reason or "Cancelled by operator",
            error=reason or "Cancelled by operator", mark_finished=True,
        )
        now_str = format_utc(utc_now())
        conn.execute(
            """UPDATE workflow_steps
               SET state = 'cancelled', worker_id = NULL, lease_expires_at = NULL, updated_at = ?
               WHERE run_id = ? AND state IN ('pending', 'waiting_approval')""",
            (now_str, run["run_id"]),
        )
        record_system_event(conn, "workflow_run_cancelled", actor, f"Cancelled workflow {run['run_id']}")
        return self.get_run(conn, run["run_id"])

    def resume_run(self, conn, run_id: str, *, approval_id: int | None = None, actor: str = "operator") -> dict:
        self._check_kill_switch(conn)
        run = self.get_run(conn, run_id)
        if run["state"] == "waiting_approval":
            step_row = conn.execute(
                "SELECT * FROM workflow_steps WHERE run_id = ? AND state = 'waiting_approval' ORDER BY step_order LIMIT 1",
                (run["run_id"],),
            ).fetchone()
            if step_row is None:
                raise WorkflowValidationError("No step is currently waiting for approval")
            aid = approval_id if approval_id is not None else step_row["approval_id"]
            if aid is None:
                raise WorkflowValidationError("approval_id is required to resume a run waiting for approval")
            arow = conn.execute("SELECT id, status, lab_id, target_id, requested_operation FROM approvals WHERE id = ?", (aid,)).fetchone()
            if arow is None or arow["status"] != "approved":
                raise WorkflowValidationError("Approval must exist and have status='approved'")
            # Deterministically re-check scope before unblocking.
            dec = validate_scope_request(
                conn,
                scope_id=run["scope_id"],
                target_id=run["target_id"],
                operation=arow["requested_operation"],
                approval_id=aid,
            )
            if not dec["allowed"]:
                raise WorkflowValidationError(f"Scope check still denied: {dec['message']}")
            now_str = format_utc(utc_now())
            conn.execute(
                "UPDATE workflow_steps SET state = 'pending', approval_id = ?, updated_at = ? WHERE id = ?",
                (aid, now_str, step_row["id"]),
            )
            transition_workflow(
                conn, run_id=run["run_id"], current_state="waiting_approval", new_state="queued",
                event="workflow_resumed_with_approval", details=f"Resumed with approval_id={aid}",
                current_step=step_row["step_id"],
            )
        elif run["state"] == "paused":
            transition_workflow(
                conn, run_id=run["run_id"], current_state="paused", new_state="queued",
                event="workflow_resumed", details="Resumed by operator",
            )
        else:
            raise WorkflowValidationError(f"Workflow in state '{run['state']}' cannot be resumed")
        record_system_event(conn, "workflow_run_resumed", actor, f"Resumed workflow {run['run_id']}")
        return self.get_run(conn, run["run_id"])

    def _find_next_eligible_step(self, conn, *, worker_id: str) -> tuple[dict, dict] | None:
        now = utc_now()
        now_str = format_utc(now)
        expires_str = format_utc(now + timedelta(seconds=self.step_lease_seconds))

        # Recover any expired leases first.
        recover_expired_workflow_steps(conn, now=now)

        # Enforce at most one concurrently running workflow step to respect max_concurrent_agents=1.
        running_steps = conn.execute("SELECT COUNT(*) FROM workflow_steps WHERE state = 'running'").fetchone()[0]
        if running_steps >= 1:
            return None

        runs = conn.execute(
            "SELECT * FROM workflow_runs WHERE state IN ('queued', 'running') ORDER BY created_at, run_id"
        ).fetchall()
        for rrow in runs:
            steps = conn.execute(
                "SELECT * FROM workflow_steps WHERE run_id = ? ORDER BY step_order",
                (rrow["run_id"],),
            ).fetchall()
            completed_ids = {s["step_id"] for s in steps if s["state"] == "completed"}
            for s in steps:
                if s["state"] != "pending":
                    continue
                deps = json.loads(s["depends_on_json"] or "[]")
                if not all(d in completed_ids for d in deps):
                    continue
                cur = conn.execute(
                    """UPDATE workflow_steps
                       SET state = 'running',
                           attempt_count = attempt_count + 1,
                           worker_id = ?,
                           lease_expires_at = ?,
                           started_at = COALESCE(started_at, ?),
                           updated_at = ?
                       WHERE id = ? AND state = 'pending'""",
                    (worker_id, expires_str, now_str, now_str, s["id"]),
                )
                if cur.rowcount == 1:
                    if rrow["state"] == "queued":
                        transition_workflow(
                            conn, run_id=rrow["run_id"], current_state="queued", new_state="running",
                            event="workflow_started", details=f"Claimed step {s['step_id']}",
                            current_step=s["step_id"], mark_started=True,
                        )
                    else:
                        conn.execute(
                            "UPDATE workflow_runs SET current_step = ?, updated_at = ? WHERE run_id = ?",
                            (s["step_id"], now_str, rrow["run_id"]),
                        )
                    record_workflow_event(
                        conn, run_id=rrow["run_id"], step_id=s["step_id"],
                        event="step_claimed", from_state="pending", to_state="running",
                        details=f"Claimed by {worker_id}",
                    )
                    fresh_run = self.get_run(conn, rrow["run_id"])
                    fresh_step = dict(conn.execute("SELECT * FROM workflow_steps WHERE id = ?", (s["id"],)).fetchone())
                    return fresh_run, fresh_step
        return None

    def tick(self, conn, *, worker_id: str = "wf-scheduler") -> dict | None:
        """Claim and execute at most one eligible workflow step safely."""
        try:
            self._check_kill_switch(conn)
        except WorkflowKillSwitchError:
            return None

        claimed = self._find_next_eligible_step(conn, worker_id=worker_id)
        if claimed is None:
            return None

        wf_run, step = claimed
        now_str = format_utc(utc_now())
        try:
            output = self.step_executor.execute_step(conn, wf_run=wf_run, step=step, actor=worker_id)
        except ApprovalRequiredSignal as sig:
            conn.execute(
                """UPDATE workflow_steps
                   SET state = 'waiting_approval', worker_id = NULL, lease_expires_at = NULL,
                       approval_id = COALESCE(?, approval_id), error = ?, updated_at = ?
                   WHERE id = ?""",
                (sig.approval_id, str(sig)[:500], now_str, step["id"]),
            )
            transition_workflow(
                conn, run_id=wf_run["run_id"], current_state="running", new_state="waiting_approval",
                event="workflow_waiting_approval", details=str(sig),
                current_step=step["step_id"],
            )
            return {"run_id": wf_run["run_id"], "step_id": step["step_id"], "outcome": "waiting_approval"}
        except ScopeDeniedSignal as sig:
            conn.execute(
                """UPDATE workflow_steps
                   SET state = 'failed', worker_id = NULL, lease_expires_at = NULL,
                       error = ?, finished_at = ?, updated_at = ?
                   WHERE id = ?""",
                (str(sig)[:500], now_str, now_str, step["id"]),
            )
            transition_workflow(
                conn, run_id=wf_run["run_id"], current_state="running", new_state="failed",
                event="workflow_scope_denied", details=str(sig),
                error=str(sig), current_step=step["step_id"], mark_finished=True,
            )
            return {"run_id": wf_run["run_id"], "step_id": step["step_id"], "outcome": "scope_denied"}
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"[:500]
            attempts = int(step["attempt_count"] or 1)
            max_attempts = int(step["max_retries"] or 0) + 1
            if attempts < max_attempts:
                conn.execute(
                    """UPDATE workflow_steps
                       SET state = 'pending', worker_id = NULL, lease_expires_at = NULL,
                           error = ?, updated_at = ?
                       WHERE id = ?""",
                    (err, now_str, step["id"]),
                )
                record_workflow_event(
                    conn, run_id=wf_run["run_id"], step_id=step["step_id"],
                    event="step_retry_scheduled", from_state="running", to_state="pending",
                    details=f"{err} (attempt {attempts}/{max_attempts})",
                )
                return {"run_id": wf_run["run_id"], "step_id": step["step_id"], "outcome": "retry"}
            conn.execute(
                """UPDATE workflow_steps
                   SET state = 'failed', worker_id = NULL, lease_expires_at = NULL,
                       error = ?, finished_at = ?, updated_at = ?
                   WHERE id = ?""",
                (err, now_str, now_str, step["id"]),
            )
            transition_workflow(
                conn, run_id=wf_run["run_id"], current_state="running", new_state="failed",
                event="workflow_failed", details=err, error=err,
                current_step=step["step_id"], mark_finished=True,
            )
            return {"run_id": wf_run["run_id"], "step_id": step["step_id"], "outcome": "failed"}

        conn.execute(
            """UPDATE workflow_steps
               SET state = 'completed', worker_id = NULL, lease_expires_at = NULL,
                   output_json = ?, error = NULL, finished_at = ?, updated_at = ?
               WHERE id = ?""",
            (json.dumps(output, sort_keys=True), now_str, now_str, step["id"]),
        )
        record_workflow_event(
            conn, run_id=wf_run["run_id"], step_id=step["step_id"],
            event="step_completed", from_state="running", to_state="completed",
            details=f"Completed {step['step_type']}",
        )

        # Complete workflow when all steps are completed/skipped.
        remaining = conn.execute(
            "SELECT COUNT(*) FROM workflow_steps WHERE run_id = ? AND state NOT IN ('completed', 'skipped')",
            (wf_run["run_id"],),
        ).fetchone()[0]
        if remaining == 0:
            transition_workflow(
                conn, run_id=wf_run["run_id"], current_state="running", new_state="completed",
                event="workflow_completed", details="All workflow steps completed",
                current_step=step["step_id"], mark_finished=True,
            )
        return {"run_id": wf_run["run_id"], "step_id": step["step_id"], "outcome": "completed"}

    def recover_on_startup(self, conn) -> list[dict]:
        seed_default_workflows(conn)
        return recover_expired_workflow_steps(conn)
