"""Lease-based crash recovery for interrupted workflow steps."""

from ..database import format_utc, parse_utc, utc_now
from .state_machine import record_workflow_event


def recover_expired_workflow_steps(conn, *, now=None) -> list[dict]:
    """Requeue or fail running workflow steps whose lease has expired."""
    current = now if now is not None else utc_now()
    now_str = format_utc(current)
    rows = conn.execute(
        """SELECT id, run_id, step_id, attempt_count, max_retries, lease_expires_at
           FROM workflow_steps
           WHERE state = 'running' AND lease_expires_at IS NOT NULL
           ORDER BY id"""
    ).fetchall()

    recovered: list[dict] = []
    for row in rows:
        exp = parse_utc(row["lease_expires_at"])
        if exp is not None and exp > current:
            continue
        step_row_id, run_id, step_id = row["id"], row["run_id"], row["step_id"]
        attempts = int(row["attempt_count"] or 0)
        max_attempts = int(row["max_retries"] or 1) + 1
        if attempts < max_attempts:
            cur = conn.execute(
                """UPDATE workflow_steps
                   SET state = 'pending', worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                   WHERE id = ? AND state = 'running' AND lease_expires_at = ?""",
                (now_str, step_row_id, row["lease_expires_at"]),
            )
            if cur.rowcount == 1:
                record_workflow_event(
                    conn, run_id=run_id, step_id=step_id, event="step_recovered",
                    from_state="running", to_state="pending",
                    details=f"Expired lease recovered (attempt {attempts}/{max_attempts})",
                )
                recovered.append({"run_id": run_id, "step_id": step_id, "action": "requeued"})
        else:
            err = f"Step lease expired after maximum attempts ({attempts}/{max_attempts})"
            cur = conn.execute(
                """UPDATE workflow_steps
                   SET state = 'failed', error = ?, worker_id = NULL, lease_expires_at = NULL,
                       finished_at = ?, updated_at = ?
                   WHERE id = ? AND state = 'running' AND lease_expires_at = ?""",
                (err, now_str, now_str, step_row_id, row["lease_expires_at"]),
            )
            if cur.rowcount == 1:
                conn.execute(
                    """UPDATE workflow_runs
                       SET state = 'failed', error = ?, finished_at = ?, updated_at = ?
                       WHERE run_id = ? AND state = 'running'""",
                    (err, now_str, now_str, run_id),
                )
                record_workflow_event(
                    conn, run_id=run_id, step_id=step_id, event="step_failed_max_retries",
                    from_state="running", to_state="failed", details=err,
                )
                recovered.append({"run_id": run_id, "step_id": step_id, "action": "failed"})
    return recovered
