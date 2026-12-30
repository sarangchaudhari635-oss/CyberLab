"""Execution Broker — the single approved gateway for controlled security tests."""

from datetime import timedelta
import json
import secrets

from ...kill_switch import record_system_event
from ..database import format_utc, utc_now
from .ctf_executor import CTFExecutor
from .evidence import EvidenceStore
from .models import (
    DEFAULT_EXEC_LEASE_SECONDS,
    TERMINAL_EXECUTION_STATES,
    ExecutionNotFoundError,
    ExecutionRequestInput,
    ExecutionValidationError,
    compute_request_hash,
    validate_execution_id,
    validate_idempotency_key,
)
from .policy import enforce_execution_policy
from .recovery import record_execution_event, recover_expired_executions
from .registry import get_operation_spec, validate_operation_parameters
from .research_executor import ResearchExecutor
from .verification import VerificationEngine


def _decode_execution(row) -> dict:
    data = dict(row)
    for col, key in (("parameters_json", "parameters"), ("expected_evidence_types_json", "expected_evidence_types"), ("result_json", "result"), ("comparison_json", "comparison")):
        raw = data.pop(col, None)
        if raw is None:
            data[key] = None if key == "result" else ([] if key == "expected_evidence_types" else {})
            continue
        try:
            data[key] = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            data[key] = None if key == "result" else ([] if key == "expected_evidence_types" else {})
    return data


class ExecutionBroker:
    def __init__(self, *, evidence_store=None, ctf_executor=None, research_executor=None, lease_seconds=DEFAULT_EXEC_LEASE_SECONDS):
        self.evidence_store = evidence_store or EvidenceStore()
        self.verification_engine = VerificationEngine(self.evidence_store)
        self.ctf_executor = ctf_executor or CTFExecutor()
        self.research_executor = research_executor or ResearchExecutor()
        self.lease_seconds = max(10, lease_seconds)

    def submit_and_optionally_execute(self, conn, req: ExecutionRequestInput, *, actor: str = "operator") -> dict:
        domain = req.domain.strip().lower()
        if domain not in {"ctf", "vulnerability_research"}:
            raise ExecutionValidationError(f"Unsupported domain: {req.domain!r}")
        idem_key = validate_idempotency_key(req.idempotency_key)
        existing = conn.execute("SELECT * FROM execution_requests WHERE idempotency_key = ?", (idem_key,)).fetchone()
        if existing is not None:
            decoded = _decode_execution(existing)
            decoded["deduplicated"] = True
            return decoded

        spec = get_operation_spec(domain, req.operation)
        clean_params = validate_operation_parameters(spec, req.parameters)
        req_hash = compute_request_hash(
            domain=domain, operation=req.operation,
            challenge_id=req.challenge_id, lab_id=req.lab_id,
            target_id=req.target_id, parameters=clean_params,
        )
        recover_expired_executions(conn)
        policy_ctx = enforce_execution_policy(
            conn, domain=domain, spec=spec, operation=req.operation, request_hash=req_hash,
            challenge_id=req.challenge_id, lab_id=req.lab_id, target_id=req.target_id,
            scope_id=req.scope_id, approval_id=req.approval_id, parameters=clean_params,
            timeout_seconds=req.timeout_seconds, max_output_bytes=req.max_output_bytes,
            max_memory_mb=req.max_memory_mb, max_cpus=req.max_cpus,
        )

        exec_id = f"exec-{secrets.token_hex(6)}"
        now_str = format_utc(utc_now())
        conn.execute(
            """INSERT INTO execution_requests (
                   execution_id, idempotency_key, request_hash,
                   workflow_run_id, workflow_step_id, domain,
                   challenge_id, lab_id, target_id, operation, parameters_json,
                   scope_id, approval_id, hypothesis_id, test_plan_ref,
                   expected_evidence_types_json, requesting_agent,
                   state, timeout_seconds, max_output_bytes, max_memory_mb, max_cpus,
                   created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?)""",
            (
                exec_id, idem_key, req_hash,
                req.workflow_run_id, req.workflow_step_id, domain,
                req.challenge_id, req.lab_id, req.target_id, req.operation, json.dumps(clean_params),
                req.scope_id, req.approval_id, req.hypothesis_id, req.test_plan_ref,
                json.dumps(req.expected_evidence_types), req.requesting_agent,
                req.timeout_seconds, req.max_output_bytes, req.max_memory_mb, req.max_cpus,
                now_str, now_str,
            ),
        )
        record_execution_event(conn, execution_id=exec_id, event="execution_queued", from_state=None, to_state="queued", actor=actor, details=f"Authorized {domain}:{req.operation} (hash={req_hash[:12]})")
        record_system_event(conn, "execution_created", actor, f"Created execution {exec_id} ({req.operation})")
        if not req.auto_execute:
            return self.get_execution(conn, exec_id)
        return self._execute_locked(conn, exec_id, spec=spec, policy_ctx=policy_ctx, actor=actor)

    def _execute_locked(self, conn, exec_id: str, *, spec: dict, policy_ctx: dict, actor: str, previous_result: dict | None = None) -> dict:
        row = self.get_execution(conn, exec_id)
        now = utc_now()
        now_str = format_utc(now)
        lease_exp = format_utc(now + timedelta(seconds=min(self.lease_seconds, int(row["timeout_seconds"]) + 15)))
        conn.execute(
            "UPDATE execution_requests SET state = 'running', started_at = ?, lease_expires_at = ?, updated_at = ? WHERE execution_id = ? AND state = 'queued'",
            (now_str, lease_exp, now_str, exec_id),
        )
        record_execution_event(conn, execution_id=exec_id, event="execution_started", from_state="queued", to_state="running", actor=actor)

        if row["domain"] == "ctf":
            outcome = self.ctf_executor.execute(operation=row["operation"], challenge_uid=policy_ctx["challenge_uid"], parameters=row["parameters"], max_output_bytes=int(row["max_output_bytes"]))
        else:
            try:
                outcome = self.research_executor.execute(
                    operation=row["operation"], target=policy_ctx["target"],
                    parameters=row["parameters"], timeout_seconds=int(row["timeout_seconds"]),
                    max_output_bytes=int(row["max_output_bytes"]),
                    allowed_networks=policy_ctx.get("allowed_networks"),
                )
            except Exception as exc:
                from .models import ExecutionPolicyError
                if isinstance(exc, ExecutionPolicyError):
                    conn.execute(
                        "UPDATE execution_requests SET state = 'denied', error = ?, lease_expires_at = NULL, finished_at = ?, updated_at = ? WHERE execution_id = ?",
                        (str(exc)[:500], format_utc(utc_now()), format_utc(utc_now()), exec_id),
                    )
                    record_execution_event(conn, execution_id=exec_id, event="execution_denied", from_state="running", to_state="denied", actor="network_policy", details=str(exc))
                    raise
                raise

        end_str = format_utc(utc_now())
        final_state = "timed_out" if outcome.get("timed_out") else ("completed" if outcome.get("success") else "failed")
        err = None if outcome.get("success") else str(outcome.get("stderr") or outcome.get("error_category") or "execution_failed")[:500]
        comparison = None
        if previous_result is not None:
            curr_diag = outcome.get("diagnostics") or {}
            comparison = {
                "previous_status_code": previous_result.get("status_code"),
                "current_status_code": curr_diag.get("status_code"),
                "status_code_match": previous_result.get("status_code") == curr_diag.get("status_code"),
                "previous_body_sha256": previous_result.get("body_sha256"),
                "current_body_sha256": curr_diag.get("body_sha256"),
                "body_sha256_match": (
                    previous_result.get("body_sha256") == curr_diag.get("body_sha256")
                    if previous_result.get("body_sha256") and curr_diag.get("body_sha256")
                    else None
                ),
            }
        conn.execute(
            """UPDATE execution_requests
               SET state = ?, worker_id = ?, runner_version = ?, lease_expires_at = NULL,
                   exit_status = ?, result_json = ?, comparison_json = ?, stdout_bounded = ?, stderr_bounded = ?,
                   error = ?, finished_at = ?, updated_at = ?
               WHERE execution_id = ?""",
            (
                final_state, str(outcome.get("worker_id") or "unknown")[:64],
                str(outcome.get("runner_version") or "")[:64] or None,
                outcome.get("exit_status"),
                json.dumps(outcome.get("diagnostics") or {}, sort_keys=True),
                json.dumps(comparison, sort_keys=True) if comparison is not None else None,
                str(outcome.get("stdout") or "")[: int(row["max_output_bytes"])],
                str(outcome.get("stderr") or "")[:4000], err, end_str, end_str, exec_id,
            ),
        )
        record_execution_event(conn, execution_id=exec_id, event=f"execution_{final_state}", from_state="running", to_state=final_state, actor=str(outcome.get("worker_id") or actor), details=err or "Execution completed")

        ev_payload = {
            "execution_id": exec_id, "domain": row["domain"], "operation": row["operation"],
            "parameters": row["parameters"], "worker_id": outcome.get("worker_id"),
            "exit_status": outcome.get("exit_status"), "diagnostics": outcome.get("diagnostics") or {},
            "candidate_flags": outcome.get("candidate_flags") or [], "collected_at": end_str,
        }
        evidence = self.evidence_store.store_evidence(
            conn, execution_id=exec_id, workflow_run_id=row.get("workflow_run_id"), domain=row["domain"],
            challenge_id=row.get("challenge_id"), lab_id=row.get("lab_id"), target_id=row.get("target_id"),
            evidence_category=spec["evidence_category"], collection_method=row["operation"],
            payload=ev_payload, hypothesis_id=row.get("hypothesis_id"), test_plan_ref=row.get("test_plan_ref"),
            actor=str(outcome.get("worker_id") or "broker"),
        )
        fresh = self.get_execution(conn, exec_id)
        fresh["approval_required_flag"] = bool(spec.get("approval_required"))
        verification = self.verification_engine.evaluate_execution(conn, exec_row=fresh, evidence_list=[evidence], execution_result=outcome)
        fresh.pop("approval_required_flag", None)
        fresh["evidence"] = [self.evidence_store.get_evidence(conn, evidence["evidence_id"])]
        fresh["verification"] = verification
        return fresh

    def get_execution(self, conn, execution_id: str) -> dict:
        eid = validate_execution_id(execution_id)
        row = conn.execute("SELECT * FROM execution_requests WHERE execution_id = ?", (eid,)).fetchone()
        if row is None:
            raise ExecutionNotFoundError(f"Execution request not found: {eid}")
        return _decode_execution(row)

    def list_executions(self, conn, *, domain: str | None = None, state: str | None = None, limit: int = 50) -> list[dict]:
        clauses, params = [], []
        if domain:
            clauses.append("domain = ?")
            params.append(domain.strip().lower())
        if state:
            clauses.append("state = ?")
            params.append(state.strip().lower())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        return [_decode_execution(r) for r in conn.execute(f"SELECT * FROM execution_requests {where_sql} ORDER BY created_at DESC LIMIT ?", tuple(params)).fetchall()]

    def cancel_execution(self, conn, execution_id: str, *, reason: str | None = None, actor: str = "operator") -> dict:
        row = self.get_execution(conn, execution_id)
        if row["state"] in TERMINAL_EXECUTION_STATES:
            raise ExecutionValidationError(f"Cannot cancel terminal execution in state '{row['state']}'")
        now_str = format_utc(utc_now())
        conn.execute(
            "UPDATE execution_requests SET state = 'cancelled', error = ?, lease_expires_at = NULL, finished_at = ?, updated_at = ? WHERE execution_id = ?",
            (reason or "Cancelled by operator", now_str, now_str, row["execution_id"]),
        )
        record_execution_event(conn, execution_id=row["execution_id"], event="execution_cancelled", from_state=row["state"], to_state="cancelled", actor=actor, details=reason or "Cancelled by operator")
        return self.get_execution(conn, row["execution_id"])

    def repeat_execution(
        self,
        conn,
        previous_execution_id: str,
        *,
        idempotency_key: str,
        approval_id: int | None = None,
        actor: str = "operator",
    ) -> dict:
        """Re-run a completed/terminal verification with full policy revalidation and provenance."""
        prev = self.get_execution(conn, previous_execution_id)
        if prev["state"] not in TERMINAL_EXECUTION_STATES:
            raise ExecutionValidationError("Only terminal executions can be repeated")

        idem_key = validate_idempotency_key(idempotency_key)
        existing = conn.execute("SELECT * FROM execution_requests WHERE idempotency_key = ?", (idem_key,)).fetchone()
        if existing is not None:
            decoded = _decode_execution(existing)
            decoded["deduplicated"] = True
            return decoded

        spec = get_operation_spec(prev["domain"], prev["operation"])
        clean_params = prev["parameters"] or {}
        req_hash = compute_request_hash(
            domain=prev["domain"], operation=prev["operation"],
            challenge_id=prev.get("challenge_id"), lab_id=prev.get("lab_id"),
            target_id=prev.get("target_id"), parameters=clean_params,
        )
        recover_expired_executions(conn)
        use_approval = approval_id if approval_id is not None else prev.get("approval_id")
        policy_ctx = enforce_execution_policy(
            conn, domain=prev["domain"], spec=spec, operation=prev["operation"],
            request_hash=req_hash, challenge_id=prev.get("challenge_id"),
            lab_id=prev.get("lab_id"), target_id=prev.get("target_id"),
            scope_id=prev.get("scope_id"), approval_id=use_approval,
            parameters=clean_params, timeout_seconds=int(prev["timeout_seconds"]),
            max_output_bytes=int(prev["max_output_bytes"]),
            max_memory_mb=int(prev["max_memory_mb"]), max_cpus=float(prev["max_cpus"]),
        )

        new_exec_id = f"exec-{secrets.token_hex(6)}"
        now_str = format_utc(utc_now())
        conn.execute(
            """INSERT INTO execution_requests (
                   execution_id, idempotency_key, request_hash, previous_execution_id,
                   workflow_run_id, workflow_step_id, domain,
                   challenge_id, lab_id, target_id, operation, parameters_json,
                   scope_id, approval_id, hypothesis_id, test_plan_ref,
                   expected_evidence_types_json, requesting_agent,
                   state, timeout_seconds, max_output_bytes, max_memory_mb, max_cpus,
                   created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?)""",
            (
                new_exec_id, idem_key, req_hash, prev["execution_id"],
                prev.get("workflow_run_id"), prev.get("workflow_step_id"), prev["domain"],
                prev.get("challenge_id"), prev.get("lab_id"), prev.get("target_id"),
                prev["operation"], json.dumps(clean_params), prev.get("scope_id"), use_approval,
                prev.get("hypothesis_id"), prev.get("test_plan_ref"),
                json.dumps(prev.get("expected_evidence_types") or []), prev.get("requesting_agent"),
                int(prev["timeout_seconds"]), int(prev["max_output_bytes"]),
                int(prev["max_memory_mb"]), float(prev["max_cpus"]), now_str, now_str,
            ),
        )
        record_execution_event(
            conn, execution_id=new_exec_id, event="execution_repeated",
            from_state=None, to_state="queued", actor=actor,
            details=f"Repeat of {prev['execution_id']}",
        )
        return self._execute_locked(conn, new_exec_id, spec=spec, policy_ctx=policy_ctx, actor=actor, previous_result=prev.get("result"))
