"""Lease recovery for interrupted or timed-out execution requests."""

from ..database import format_utc, parse_utc, utc_now


def record_execution_event(
    conn,
    *,
    execution_id: str,
    event: str,
    from_state: str | None = None,
    to_state: str | None = None,
    actor: str = "broker",
    details: str | None = None,
) -> None:
    conn.execute(
        """INSERT INTO execution_events (
               execution_id, event, from_state, to_state, actor, details, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            execution_id,
            event[:64],
            from_state,
            to_state,
            actor[:120],
            (details or "")[:1000] if details is not None else None,
            format_utc(utc_now()),
        ),
    )


def recover_expired_executions(conn, *, now=None) -> list[dict]:
    """Mark expired running execution requests `timed_out` cleanly without re-running them.

    Unlike pure read steps, security-test executions are NOT blindly retried on
    expired leases to prevent duplicate side effects; operators/workflows must
    inspect status or submit a new explicit request.
    """
    current = now if now is not None else utc_now()
    now_str = format_utc(current)
    rows = conn.execute(
        """SELECT execution_id, worker_id, lease_expires_at
           FROM execution_requests
           WHERE state = 'running' AND lease_expires_at IS NOT NULL"""
    ).fetchall()

    recovered: list[dict] = []
    for row in rows:
        exp = parse_utc(row["lease_expires_at"])
        if exp is not None and exp > current:
            continue
        eid = row["execution_id"]
        err = "Execution lease expired; marked timed_out without duplicate retry"
        cur = conn.execute(
            """UPDATE execution_requests
               SET state = 'timed_out',
                   error = ?,
                   lease_expires_at = NULL,
                   finished_at = ?,
                   updated_at = ?
               WHERE execution_id = ? AND state = 'running' AND lease_expires_at = ?""",
            (err, now_str, now_str, eid, row["lease_expires_at"]),
        )
        if cur.rowcount == 1:
            record_execution_event(
                conn,
                execution_id=eid,
                event="execution_timed_out",
                from_state="running",
                to_state="timed_out",
                actor="recovery",
                details=err,
            )
            recovered.append({"execution_id": eid, "action": "timed_out"})
    return recovered
