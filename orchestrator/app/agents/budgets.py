"""Deterministic concurrency, iteration, duration, token, and context budget guards."""

from datetime import datetime
from ...resource_config import load_resource_config
from ..database import parse_utc, utc_now
from .models import ACTIVE_RUN_STATES, AgentBudgetError

MAX_CONTEXT_CHARS = 8000
MAX_TOOL_OUTPUT_CHARS = 4000
DEFAULT_PROVIDER_TIMEOUT_SECONDS = 30
DEFAULT_MAX_TOKENS_PER_RUN = 16000


def resolve_run_budgets(
    agent_def: dict,
    *,
    requested_iterations: int | None = None,
    requested_duration: int | None = None,
    requested_tokens: int | None = None,
) -> dict:
    """Clamp requested budgets to both agent definition and global resource limits."""
    cfg = load_resource_config()
    max_iter_cap = min(int(agent_def["max_iterations"]), cfg.max_agent_iterations)
    max_dur_cap = min(int(agent_def["max_duration_seconds"]), cfg.max_execution_duration_seconds)
    max_tok_cap = int(agent_def["max_tokens"])

    max_iterations = (
        min(requested_iterations, max_iter_cap)
        if requested_iterations is not None
        else max_iter_cap
    )
    max_duration = (
        min(requested_duration, max_dur_cap)
        if requested_duration is not None
        else max_dur_cap
    )
    max_tokens = (
        min(requested_tokens, max_tok_cap)
        if requested_tokens is not None
        else max_tok_cap
    )
    return {
        "max_iterations": max(1, max_iterations),
        "max_duration_seconds": max(10, max_duration),
        "max_tokens": max(100, max_tokens),
    }


def check_agent_slot(conn, *, exclude_run_id: str | None = None) -> None:
    """Enforce global `max_concurrent_agents` across active `agent_runs`."""
    cfg = load_resource_config()
    placeholders = ", ".join("?" for _ in ACTIVE_RUN_STATES)
    params = list(ACTIVE_RUN_STATES)
    extra = ""
    if exclude_run_id:
        extra = " AND run_id != ?"
        params.append(exclude_run_id)
    active = conn.execute(
        f"SELECT COUNT(*) FROM agent_runs WHERE state IN ({placeholders}){extra}",
        tuple(params),
    ).fetchone()[0]
    if active >= cfg.max_concurrent_agents:
        raise AgentBudgetError(
            f"Maximum concurrent agents reached ({active}/{cfg.max_concurrent_agents})"
        )


def check_run_budget(run: dict, *, now: datetime | None = None) -> None:
    """Raise `AgentBudgetError` if iteration, duration, or token budgets are exhausted."""
    current = now if now is not None else utc_now()
    if int(run["current_iteration"]) >= int(run["max_iterations"]):
        raise AgentBudgetError(
            f"Iteration budget exhausted ({run['current_iteration']}/{run['max_iterations']})"
        )
    if int(run["tokens_used"]) >= int(run["max_tokens"]):
        raise AgentBudgetError(
            f"Token budget exhausted ({run['tokens_used']}/{run['max_tokens']})"
        )
    started = parse_utc(run.get("started_at"))
    if started is not None:
        elapsed = (current - started).total_seconds()
        if elapsed >= int(run["max_duration_seconds"]):
            raise AgentBudgetError(
                f"Execution duration budget exhausted ({elapsed:.1f}s >= {run['max_duration_seconds']}s)"
            )
