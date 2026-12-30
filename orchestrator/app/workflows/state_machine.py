"""Deterministic workflow and step state transitions with audit events."""

from ..database import format_utc, utc_now
from .models import WorkflowValidationError, WORKFLOW_STATES, STEP_STATES

ALLOWED_WORKFLOW_TRANSITIONS: dict[str, set[str]] = {
    "queued": {"running", "waiting_approval", "paused", "failed", "cancelled", "budget_exhausted"},
    "running": {"running", "waiting_approval", "paused", "completed", "failed", "cancelled", "budget_exhausted"},
    "waiting_approval": {"queued", "running", "paused", "failed", "cancelled"},
    "paused": {"queued", "running", "waiting_approval", "failed", "cancelled"},
    "completed": set(),
    "failed": set(),
    "cancelled": set(),
    "budget_exhausted": set(),
}

ALLOWED_STEP_TRANSITIONS: dict[str, set[str]] = {
    "pending": {"running", "waiting_approval", "skipped", "cancelled", "failed"},
    "running": {"pending", "waiting_approval", "completed", "failed", "cancelled"},
    "waiting_approval": {"pending", "running", "cancelled", "failed"},
    "completed": set(),
    "failed": {"pending", "cancelled"},
    "skipped": set(),
    "cancelled": set(),
}


def record_workflow_event(
    conn,
    *,
    run_id: str,
    event: str,
    step_id: str | None = None,
    from_state: str | None = None,
    to_state: str | None = None,
    details: str | None = None,
) -> None:
    conn.execute(
        """INSERT INTO workflow_events (
               run_id, step_id, event, from_state, to_state, details, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            run_id,
            step_id,
            event[:64],
            from_state,
            to_state,
            (details or "")[:1000] if details is not None else None,
            format_utc(utc_now()),
        ),
    )


def transition_workflow(
    conn,
    *,
    run_id: str,
    current_state: str,
    new_state: str,
    event: str,
    details: str | None = None,
    error: str | None = None,
    research_status: str | None = None,
    current_step: str | None = None,
    mark_started: bool = False,
    mark_finished: bool = False,
) -> None:
    if new_state not in WORKFLOW_STATES:
        raise WorkflowValidationError(f"Unknown workflow state: {new_state!r}")
    if new_state not in ALLOWED_WORKFLOW_TRANSITIONS.get(current_state, set()):
        raise WorkflowValidationError(
            f"Invalid workflow transition: {current_state!r} -> {new_state!r}"
        )
    now_str = format_utc(utc_now())
    sets = ["state = ?", "updated_at = ?"]
    params: list = [new_state, now_str]
    if error is not None:
        sets.append("error = ?")
        params.append(error[:1000])
    if research_status is not None:
        sets.append("research_status = ?")
        params.append(research_status)
    if current_step is not None:
        sets.append("current_step = ?")
        params.append(current_step)
    if mark_started:
        sets.append("started_at = COALESCE(started_at, ?)")
        params.append(now_str)
    if mark_finished:
        sets.append("finished_at = ?")
        params.append(now_str)
    params.append(run_id)
    conn.execute(f"UPDATE workflow_runs SET {', '.join(sets)} WHERE run_id = ?", tuple(params))
    record_workflow_event(
        conn,
        run_id=run_id,
        event=event,
        step_id=current_step,
        from_state=current_state,
        to_state=new_state,
        details=details,
    )


def transition_step(
    conn,
    *,
    step_row_id: int,
    run_id: str,
    step_id: str,
    current_state: str,
    new_state: str,
    event: str,
    details: str | None = None,
) -> None:
    if new_state not in STEP_STATES:
        raise WorkflowValidationError(f"Unknown step state: {new_state!r}")
    if new_state not in ALLOWED_STEP_TRANSITIONS.get(current_state, set()):
        raise WorkflowValidationError(
            f"Invalid step transition: {current_state!r} -> {new_state!r}"
        )
    record_workflow_event(
        conn,
        run_id=run_id,
        step_id=step_id,
        event=event,
        from_state=current_state,
        to_state=new_state,
        details=details,
    )
