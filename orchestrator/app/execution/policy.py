"""Deterministic execution policy enforcement (kill switch, scope, approval, resources)."""

from ...kill_switch import get_system_state
from ...resource_config import load_resource_config
from ...scope_engine import parse_utc, validate_scope_request, validate_target_host
from ..database import utc_now
from .models import (
    ExecutionKillSwitchError,
    ExecutionNotFoundError,
    ExecutionPolicyError,
    ExecutionValidationError,
)


def enforce_execution_policy(
    conn,
    *,
    domain: str,
    spec: dict,
    operation: str,
    request_hash: str,
    challenge_id: int | None,
    lab_id: int | None,
    target_id: int | None,
    scope_id: int | None,
    approval_id: int | None,
    parameters: dict,
    timeout_seconds: int,
    max_output_bytes: int,
    max_memory_mb: int,
    max_cpus: float,
) -> dict:
    """Validate every deterministic safety gate before dispatching any execution."""
    # 1. Global kill switch
    has_sc = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_control'"
    ).fetchone()
    if has_sc is not None:
        ks = get_system_state(conn=conn)
        if ks["stopped"]:
            raise ExecutionKillSwitchError(
                f"Global kill switch is active: {ks['reason'] or 'stopped'}"
            )

    # 2. Resource limits
    cfg = load_resource_config()
    if timeout_seconds > cfg.max_execution_duration_seconds:
        raise ExecutionPolicyError(
            f"Requested timeout {timeout_seconds}s exceeds max {cfg.max_execution_duration_seconds}s",
            reason_code="timeout_exceeds_limit",
        )
    if max_memory_mb > int(cfg.default_worker_memory_gb * 1024):
        raise ExecutionPolicyError(
            f"Requested memory {max_memory_mb}MB exceeds limit {int(cfg.default_worker_memory_gb * 1024)}MB",
            reason_code="memory_exceeds_limit",
        )
    if max_cpus > cfg.default_worker_cpus:
        raise ExecutionPolicyError(
            f"Requested CPUs {max_cpus} exceeds limit {cfg.default_worker_cpus}",
            reason_code="cpu_exceeds_limit",
        )

    # 3. Single active security-test execution cap
    active_execs = conn.execute(
        "SELECT COUNT(*) FROM execution_requests WHERE state = 'running'"
    ).fetchone()[0]
    if active_execs >= cfg.max_docker_workers:
        raise ExecutionPolicyError(
            f"Maximum concurrent worker executions reached ({active_execs}/{cfg.max_docker_workers})",
            reason_code="worker_concurrency_exceeded",
        )

    # 4. Domain-specific validation
    if domain == "ctf":
        if challenge_id is None:
            raise ExecutionValidationError("CTF executions require challenge_id")
        crow = conn.execute(
            "SELECT id, challenge_uid, status FROM challenges WHERE id = ?",
            (challenge_id,),
        ).fetchone()
        if crow is None:
            raise ExecutionNotFoundError(f"Challenge {challenge_id} not found")
        if crow["status"] == "rejected":
            raise ExecutionPolicyError("Cannot execute against a rejected challenge", reason_code="challenge_rejected")
        rel = parameters.get("relative_path")
        if rel:
            frow = conn.execute(
                "SELECT id, sha256 FROM challenge_files WHERE challenge_id = ? AND relative_path = ?",
                (challenge_id, rel),
            ).fetchone()
            if frow is None:
                raise ExecutionPolicyError(
                    "Target file does not belong to this challenge",
                    reason_code="file_not_in_challenge",
                )

        # Approval check for intrusive CTF operations (e.g. ctf_isolated_program)
        if spec.get("approval_required"):
            _verify_parameter_bound_approval(
                conn,
                approval_id=approval_id,
                expected_hash=request_hash,
                lab_id=None,
                target_id=None,
                operation=operation,
            )

        return {"challenge_uid": crow["challenge_uid"], "scope_decision": None}

    # --- Vulnerability Research Domain ---
    if lab_id is None or target_id is None or scope_id is None:
        raise ExecutionValidationError("Research executions require lab_id, target_id, and scope_id")

    target_row = conn.execute(
        "SELECT * FROM lab_targets WHERE id = ?",
        (target_id,),
    ).fetchone()
    if target_row is None:
        raise ExecutionNotFoundError(f"Target {target_id} not found")
    if target_row["lab_id"] != lab_id:
        raise ExecutionPolicyError("Target does not belong to specified lab", reason_code="target_lab_mismatch")
    auth_status = target_row["authorization_status"] if "authorization_status" in target_row.keys() else "authorized"
    if auth_status != "authorized":
        raise ExecutionPolicyError(
            f"Target is not authorized for verification (authorization_status={auth_status})",
            reason_code="target_not_authorized",
        )

    # Refuse public / global targets even if somehow present in DB
    try:
        validate_target_host(target_row["host_identifier"])
    except ValueError as exc:
        raise ExecutionPolicyError(str(exc), reason_code="public_target_forbidden") from exc

    # Authoritative scope check via existing scope_engine.py (never reimplemented)
    decision = validate_scope_request(
        conn,
        scope_id=scope_id,
        target_id=target_id,
        operation=operation,
        approval_id=approval_id,
    )
    if not decision["allowed"]:
        raise ExecutionPolicyError(
            decision["message"],
            reason_code=decision.get("reason_code") or "scope_denied",
            details=decision,
        )

    # Extra parameter-bound approval verification for intrusive / state-changing checks
    if spec.get("approval_required") or decision.get("approval_required"):
        _verify_parameter_bound_approval(
            conn,
            approval_id=decision.get("approval_id") or approval_id,
            expected_hash=request_hash,
            lab_id=lab_id,
            target_id=target_id,
            operation=operation,
        )

    scope_row = conn.execute("SELECT allowed_networks FROM lab_scope WHERE id = ?", (scope_id,)).fetchone()
    allowed_networks = scope_row["allowed_networks"] if scope_row is not None else "[]"
    return {"target": dict(target_row), "scope_decision": decision, "allowed_networks": allowed_networks}


def _verify_parameter_bound_approval(
    conn,
    *,
    approval_id: int | None,
    expected_hash: str,
    lab_id: int | None,
    target_id: int | None,
    operation: str,
) -> None:
    if approval_id is None:
        raise ExecutionPolicyError(
            f"Human approval is required for operation '{operation}'",
            reason_code="approval_required",
        )
    row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
    if row is None:
        raise ExecutionPolicyError("Approval record not found", reason_code="approval_not_found")
    if row["status"] != "approved":
        raise ExecutionPolicyError(
            f"Approval is not granted (status={row['status']})",
            reason_code="approval_not_granted",
        )
    if row["requested_operation"].strip().lower() != operation.strip().lower():
        raise ExecutionPolicyError(
            "Approval operation does not match execution request",
            reason_code="approval_mismatch",
        )
    if lab_id is not None and row["lab_id"] != lab_id:
        raise ExecutionPolicyError("Approval lab does not match", reason_code="approval_mismatch")
    if target_id is not None and row["target_id"] != target_id:
        raise ExecutionPolicyError("Approval target does not match", reason_code="approval_mismatch")

    exp = parse_utc(row["expires_at"])
    if exp is None or exp <= utc_now():
        raise ExecutionPolicyError("Approval has expired", reason_code="approval_expired")

    # Parameter-binding check: if request_hash was bound, ANY parameter change invalidates it.
    bound_hash = row["request_hash"] if "request_hash" in row.keys() else None
    if bound_hash and bound_hash != expected_hash:
        raise ExecutionPolicyError(
            "Execution parameters changed since approval was granted; new approval required",
            reason_code="approval_parameters_changed",
        )
