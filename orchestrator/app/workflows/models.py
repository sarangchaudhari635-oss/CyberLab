"""Workflow lifecycle models, Pydantic schemas, and exception hierarchy."""

import re
from pydantic import BaseModel, Field

WORKFLOW_STATES = {
    "queued",
    "running",
    "waiting_approval",
    "paused",
    "completed",
    "failed",
    "cancelled",
    "budget_exhausted",
}

STEP_STATES = {
    "pending",
    "running",
    "waiting_approval",
    "completed",
    "failed",
    "skipped",
    "cancelled",
}

TERMINAL_WORKFLOW_STATES = {"completed", "failed", "cancelled", "budget_exhausted"}
TERMINAL_STEP_STATES = {"completed", "failed", "skipped", "cancelled"}

CTF_RESEARCH_STATUSES = {
    "analysis_in_progress",
    "awaiting_input",
    "candidate_solution",
    "verified_solution",
    "unsolved",
}

VULN_RESEARCH_STATUSES = {
    "proposed",
    "planned",
    "approved",
    "tested",
    "confirmed",
    "rejected",
    "inconclusive",
}

_WORKFLOW_RUN_ID_RE = re.compile(r"^wf-[0-9a-f]{12}$")
_WORKFLOW_ID_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")

MAX_ACTIVE_WORKFLOW_RUNS_DEFAULT = 2
MAX_WORKFLOW_STEPS_DEFAULT = 20
DEFAULT_STEP_LEASE_SECONDS = 60


class WorkflowError(Exception):
    """Base error for workflow orchestration."""


class WorkflowValidationError(WorkflowError):
    """Raised when workflow definitions, inputs, or state transitions are invalid."""


class WorkflowNotFoundError(WorkflowError):
    """Raised when a workflow definition or run does not exist."""


class WorkflowAuthorizationError(WorkflowError):
    """Raised when scope or approval validation denies a workflow step."""


class WorkflowBudgetError(WorkflowError):
    """Raised when active workflow, step count, or execution budgets are exceeded."""


class WorkflowKillSwitchError(WorkflowError):
    """Raised when the global kill switch prevents creating or advancing workflows."""


def validate_workflow_id(workflow_id: str) -> str:
    if not isinstance(workflow_id, str) or not _WORKFLOW_ID_RE.match(workflow_id):
        raise WorkflowValidationError("Invalid workflow_id format")
    return workflow_id


def validate_workflow_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _WORKFLOW_RUN_ID_RE.match(run_id):
        raise WorkflowValidationError("Invalid workflow run_id format")
    return run_id


class WorkflowRunCreateRequest(BaseModel):
    workflow_id: str = Field(min_length=3, max_length=64)
    objective: str = Field(min_length=1, max_length=2000)
    task_id: int | None = Field(default=None, ge=1)
    challenge_id: int | None = Field(default=None, ge=1)
    lab_id: int | None = Field(default=None, ge=1)
    target_id: int | None = Field(default=None, ge=1)
    scope_id: int | None = Field(default=None, ge=1)
    provider: str = Field(default="mock", max_length=32)
    model: str | None = Field(default=None, max_length=128)
    input_data: dict = Field(default_factory=dict)
    max_agent_iterations: int | None = Field(default=None, ge=1, le=10)
    max_duration_seconds: int | None = Field(default=None, ge=10, le=600)


class WorkflowControlRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)
    approval_id: int | None = Field(default=None, ge=1)
