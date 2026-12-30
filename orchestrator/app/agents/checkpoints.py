"""Persistent checkpointing and crash recovery for interrupted agent runs."""

import json
from ..database import format_utc, utc_now


def save_checkpoint(
    conn,
    *,
    run_id: str,
    iteration_number: int,
    state: str,
    payload: dict,
) -> int:
    now_str = format_utc(utc_now())
    cursor = conn.execute(
        """INSERT INTO agent_checkpoints (
               run_id, iteration_number, state, checkpoint_json, created_at
           ) VALUES (?, ?, ?, ?, ?)""",
        (run_id, iteration_number, state, json.dumps(payload, sort_keys=True), now_str),
    )
    return cursor.lastrowid


def get_latest_checkpoint(conn, run_id: str) -> dict | None:
    row = conn.execute(
        """SELECT * FROM agent_checkpoints
           WHERE run_id = ?
           ORDER BY id DESC
           LIMIT 1""",
        (run_id,),
    ).fetchone()
    if row is None:
        return None
    data = dict(row)
    try:
        data["checkpoint"] = json.loads(data.pop("checkpoint_json", "{}"))
    except (TypeError, json.JSONDecodeError):
        data["checkpoint"] = {}
    return data


def list_checkpoints(conn, run_id: str) -> list[dict]:
    rows = conn.execute(
        """SELECT * FROM agent_checkpoints
           WHERE run_id = ?
           ORDER BY id""",
        (run_id,),
    ).fetchall()
    out = []
    for row in rows:
        data = dict(row)
        try:
            data["checkpoint"] = json.loads(data.pop("checkpoint_json", "{}"))
        except (TypeError, json.JSONDecodeError):
            data["checkpoint"] = {}
        out.append(data)
    return out


def recover_interrupted_runs(conn) -> list[str]:
    """Pause runs left in `planning`/`running` after an orchestrator crash/restart.

    Never deletes checkpoints or history, and allows explicit operator resume.
    """
    now_str = format_utc(utc_now())
    rows = conn.execute(
        """SELECT run_id, current_iteration, state
           FROM agent_runs
           WHERE state IN ('planning', 'running')"""
    ).fetchall()
    recovered: list[str] = []
    for row in rows:
        rid = row["run_id"]
        conn.execute(
            """UPDATE agent_runs
               SET state = 'paused',
                   error = 'Recovered after interruption; ready for explicit resume',
                   updated_at = ?
               WHERE run_id = ? AND state IN ('planning', 'running')""",
            (now_str, rid),
        )
        save_checkpoint(
            conn,
            run_id=rid,
            iteration_number=int(row["current_iteration"]),
            state="paused",
            payload={"reason": "crash_recovery", "previous_state": row["state"]},
        )
        recovered.append(rid)
    return recovered
