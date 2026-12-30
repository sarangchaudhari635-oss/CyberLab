"""Persistent global execution kill switch and system audit logging.

Security guarantees:
- Persisted in SQLite (`system_control`, single row `id = 1`), so a manual stop
  survives API or host restarts until an authenticated operator explicitly resumes.
- Fails closed (treated as stopped) if state is missing or corrupted.
- Never falsely claims that an in-flight operation was forcibly killed; reports
  cooperative stop status and the count of currently running leased tasks.
- Never deletes queued tasks, completed results, evidence, or logs.
"""

from pathlib import Path

try:
    from .app.database import format_utc, get_connection, utc_now
except ImportError:
    from app.database import format_utc, get_connection, utc_now

STATE_RUNNING = "running"
STATE_STOPPED = "stopped"
_VALID_STATES = {STATE_RUNNING, STATE_STOPPED}


def record_system_event(conn, event: str, actor: str, details: str) -> None:
    """Append an audit event to `system_events` without ever logging secrets."""
    conn.execute(
        """INSERT INTO system_events (event, actor, details)
           VALUES (?, ?, ?)""",
        (event[:64], (actor or "system")[:120], (details or "")[:1000]),
    )


def _ensure_row(conn) -> None:
    conn.execute(
        """INSERT OR IGNORE INTO system_control (id, state, reason, operator_id, updated_at)
           VALUES (1, 'running', NULL, 'system', ?)""",
        (format_utc(utc_now()),),
    )


def get_system_state(conn=None, db_path: Path | None = None) -> dict:
    """Read persistent kill-switch state. Fails closed if unrecognized."""
    def _read(c) -> dict:
        row = c.execute(
            "SELECT state, reason, updated_at, operator_id FROM system_control WHERE id = 1"
        ).fetchone()
        if row is None:
            return {
                "state": STATE_STOPPED,
                "stopped": True,
                "reason": "System control state missing (fail closed)",
                "updated_at": None,
                "operator_id": None,
            }
        state = row["state"]
        if state not in _VALID_STATES:
            return {
                "state": STATE_STOPPED,
                "stopped": True,
                "reason": f"Invalid persisted state (fail closed)",
                "updated_at": row["updated_at"],
                "operator_id": row["operator_id"],
            }
        return {
            "state": state,
            "stopped": state == STATE_STOPPED,
            "reason": row["reason"],
            "updated_at": row["updated_at"],
            "operator_id": row["operator_id"],
        }

    if conn is not None:
        return _read(conn)
    with get_connection(db_path) as own_conn:
        return _read(own_conn)


def is_execution_allowed(conn=None, db_path: Path | None = None) -> bool:
    return not get_system_state(conn=conn, db_path=db_path)["stopped"]


def stop_system(
    reason: str,
    *,
    operator_id: str = "operator",
    conn=None,
    db_path: Path | None = None,
) -> dict:
    """Persist global stopped state and record a stop audit event."""
    clean_reason = (reason or "Manual operator stop").strip()[:500]
    clean_op = (operator_id or "operator").strip()[:120]
    now_str = format_utc(utc_now())

    def _apply(c) -> dict:
        _ensure_row(c)
        c.execute(
            """UPDATE system_control
               SET state = ?,
                   reason = ?,
                   updated_at = ?,
                   operator_id = ?
               WHERE id = 1""",
            (STATE_STOPPED, clean_reason, now_str, clean_op),
        )
        running_leased = c.execute(
            """SELECT COUNT(*) FROM tasks
               WHERE status = 'running' AND lease_expires_at IS NOT NULL"""
        ).fetchone()[0]
        record_system_event(
            c,
            "kill_switch_stopped",
            clean_op,
            f"Global execution stopped: {clean_reason} (in-flight leased tasks: {running_leased})",
        )
        state = get_system_state(conn=c)
        state["in_flight_leased_tasks"] = running_leased
        state["termination_mode"] = (
            "cooperative_only" if running_leased > 0 else "no_in_flight_tasks"
        )
        return state

    if conn is not None:
        return _apply(conn)
    with get_connection(db_path) as own_conn:
        own_conn.execute("BEGIN IMMEDIATE")
        result = _apply(own_conn)
        own_conn.commit()
        return result


def resume_system(
    *,
    operator_id: str = "operator",
    reason: str | None = None,
    conn=None,
    db_path: Path | None = None,
) -> dict:
    """Explicitly transition global state back to `running` and audit it."""
    clean_op = (operator_id or "operator").strip()[:120]
    clean_note = (reason or "Explicit operator resume").strip()[:500]
    now_str = format_utc(utc_now())

    def _apply(c) -> dict:
        _ensure_row(c)
        c.execute(
            """UPDATE system_control
               SET state = ?,
                   reason = NULL,
                   updated_at = ?,
                   operator_id = ?
               WHERE id = 1""",
            (STATE_RUNNING, now_str, clean_op),
        )
        record_system_event(
            c,
            "kill_switch_resumed",
            clean_op,
            f"Global execution resumed: {clean_note}",
        )
        return get_system_state(conn=c)

    if conn is not None:
        return _apply(conn)
    with get_connection(db_path) as own_conn:
        own_conn.execute("BEGIN IMMEDIATE")
        result = _apply(own_conn)
        own_conn.commit()
        return result
