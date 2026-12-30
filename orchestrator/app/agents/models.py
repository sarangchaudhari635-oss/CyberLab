"""Data models, lifecycle state machine, and API schemas for agent orchestration."""

import re
from pydantic import BaseModel, Field

AGENT_RUN_STATES = {
    "queued",
    "planning",
    "running",
    "waiting_approval",
    "paused",
    "completed",
    "failed",
    "cancelled",
    "budget_exhausted",
}

ACTIVE_RUN_STATES = {"planning", "running"}
TERMINAL_RUN_STATES = {"completed", "failed", "cancelled", "budget_exhausted"}

# Deterministic lifecycle state transitions.
ALLOWED_STATE_TRANSITIONS: dict[str, set[str]] = {
    "queued": {"planning", "running", "paused", "cancelled", "failed", "budget_exhausted"},
    "planning": {"running", "waiting_approval", "paused", "cancelled", "failed", "budget_exhausted"},
    "running": {"running", "waiting_approval", "paused", "completed", "failed", "cancelled", "budget_exhausted"},
    "waiting_approval": {"running", "paused", "cancelled", "failed"},
    "paused": {"queued", "planning", "running", "cancelled", "failed"},
    "completed": set(),
    "failed": set(),
    "cancelled": set(),
    "budget_exhausted": set(),
}

_RUN_ID_RE = re.compile(r"^run-[0-9a-f]{12}$")
_AGENT_ID_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")


class AgentError(Exception):
    """Base exception for agent orchestration."""


class AgentValidationError(AgentError):
    """Raised when an agent, tool, input, or transition request is invalid."""


class AgentNotFoundError(AgentError):
    """Raised when an agent or run does not exist."""


class AgentAuthorizationError(AgentError):
    """Raised when a tool, scope, or approval check denies execution."""


class AgentBudgetError(AgentError):
    """Raised when concurrency, iteration, duration, or token budgets are exceeded."""


class AgentKillSwitchError(AgentError):
    """Raised when the global kill switch prevents starting or continuing execution."""


class ProviderError(AgentError):
    """Raised when an AI provider fails or is misconfigured."""


def validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise AgentValidationError("Invalid run_id format")
    return run_id


def validate_agent_id(agent_id: str) -> str:
    if not isinstance(agent_id, str) or not _AGENT_ID_RE.match(agent_id):
        raise AgentValidationError("Invalid agent_id format")
    return agent_id


def validate_transition(current_state: str, new_state: str) -> None:
    if new_state not in AGENT_RUN_STATES:
        raise AgentValidationError(f"Unknown agent run state: {new_state!r}")
    allowed = ALLOWED_STATE_TRANSITIONS.get(current_state, set())
    if new_state not in allowed:
        raise AgentValidationError(
            f"Invalid state transition: {current_state!r} -> {new_state!r}"
        )


class AgentRunCreateRequest(BaseModel):
    agent_id: str = Field(min_length=3, max_length=64)
    objective: str = Field(min_length=1, max_length=2000)
    task_id: int | None = Field(default=None, ge=1)
    challenge_id: int | None = Field(default=None, ge=1)
    lab_id: int | None = Field(default=None, ge=1)
    target_id: int | None = Field(default=None, ge=1)
    scope_id: int | None = Field(default=None, ge=1)
    approval_id: int | None = Field(default=None, ge=1)
    provider: str = Field(default="mock", max_length=32)
    model: str | None = Field(default=None, max_length=128)
    max_iterations: int | None = Field(default=None, ge=1, le=50)
    max_duration_seconds: int | None = Field(default=None, ge=10, le=3600)
    max_tokens: int | None = Field(default=None, ge=100, le=200000)
    input_data: dict = Field(default_factory=dict)
    auto_execute: bool = True


class AgentRunControlRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)
    approval_id: int | None = Field(default=None, ge=1)
    execute: bool = True
