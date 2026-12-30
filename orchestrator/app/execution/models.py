"""Models, enums, hashing helpers, and Pydantic schemas for controlled execution."""

import hashlib
import json
import re
from pydantic import BaseModel, Field

EXECUTION_DOMAINS = {"ctf", "vulnerability_research"}

EXECUTION_STATES = {
    "queued",
    "running",
    "waiting_approval",
    "completed",
    "failed",
    "cancelled",
    "timed_out",
    "denied",
}

TERMINAL_EXECUTION_STATES = {"completed", "failed", "cancelled", "timed_out", "denied"}

VERIFICATION_STATUSES = {
    "not_tested",
    "test_passed",
    "test_failed",
    "candidate",
    "confirmed",
    "rejected",
    "inconclusive",
}

_EXEC_ID_RE = re.compile(r"^exec-[0-9a-f]{12}$")
_EVIDENCE_ID_RE = re.compile(r"^ev-[0-9a-f]{12}$")
_VERIF_ID_RE = re.compile(r"^ver-[0-9a-f]{12}$")
_IDEM_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{4,128}$")

MAX_TIMEOUT_SECONDS = 120
MAX_OUTPUT_BYTES = 65536
MAX_MEMORY_MB = 2048
MAX_CPUS = 2.0
DEFAULT_EXEC_LEASE_SECONDS = 60


class ExecutionError(Exception):
    """Base exception for the Execution Broker."""


class ExecutionValidationError(ExecutionError):
    """Raised on malformed or unsupported execution requests."""


class ExecutionNotFoundError(ExecutionError):
    """Raised when an execution, evidence, or verification record is missing."""


class ExecutionPolicyError(ExecutionError):
    """Raised when scope, approval, allowlist, or resource policy denies execution."""

    def __init__(self, message: str, reason_code: str = "policy_denied", details: dict | None = None):
        super().__init__(message)
        self.reason_code = reason_code
        self.details = details or {}


class ExecutionKillSwitchError(ExecutionError):
    """Raised when the global kill switch prevents execution."""


class ExecutionIntegrityError(ExecutionError):
    """Raised when immutable evidence integrity verification fails."""


def validate_execution_id(execution_id: str) -> str:
    if not isinstance(execution_id, str) or not _EXEC_ID_RE.match(execution_id):
        raise ExecutionValidationError("Invalid execution_id format")
    return execution_id


def validate_evidence_id(evidence_id: str) -> str:
    if not isinstance(evidence_id, str) or not _EVIDENCE_ID_RE.match(evidence_id):
        raise ExecutionValidationError("Invalid evidence_id format")
    return evidence_id


def validate_verification_id(verification_id: str) -> str:
    if not isinstance(verification_id, str) or not _VERIF_ID_RE.match(verification_id):
        raise ExecutionValidationError("Invalid verification_id format")
    return verification_id


def compute_request_hash(
    *,
    domain: str,
    operation: str,
    challenge_id: int | None,
    lab_id: int | None,
    target_id: int | None,
    parameters: dict,
) -> str:
    """Compute a canonical SHA-256 fingerprint binding approval to exact parameters."""
    canonical = json.dumps(
        {
            "domain": domain,
            "operation": operation,
            "challenge_id": challenge_id,
            "lab_id": lab_id,
            "target_id": target_id,
            "parameters": parameters or {},
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ExecutionRequestInput(BaseModel):
    domain: str = Field(min_length=3, max_length=32)
    operation: str = Field(min_length=3, max_length=64)
    idempotency_key: str = Field(min_length=4, max_length=128)
    workflow_run_id: str | None = Field(default=None, max_length=64)
    workflow_step_id: str | None = Field(default=None, max_length=64)
    challenge_id: int | None = Field(default=None, ge=1)
    lab_id: int | None = Field(default=None, ge=1)
    target_id: int | None = Field(default=None, ge=1)
    scope_id: int | None = Field(default=None, ge=1)
    approval_id: int | None = Field(default=None, ge=1)
    hypothesis_id: int | None = Field(default=None, ge=1)
    test_plan_ref: str | None = Field(default=None, max_length=256)
    parameters: dict = Field(default_factory=dict)
    expected_evidence_types: list[str] = Field(default_factory=list, max_length=10)
    requesting_agent: str | None = Field(default=None, max_length=64)
    timeout_seconds: int = Field(default=30, ge=5, le=MAX_TIMEOUT_SECONDS)
    max_output_bytes: int = Field(default=16384, ge=512, le=MAX_OUTPUT_BYTES)
    max_memory_mb: int = Field(default=512, ge=64, le=MAX_MEMORY_MB)
    max_cpus: float = Field(default=1.0, ge=0.25, le=MAX_CPUS)
    auto_execute: bool = True


class ExecutionCancelRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


class ExecutionRepeatRequest(BaseModel):
    idempotency_key: str = Field(min_length=4, max_length=128)
    approval_id: int | None = Field(default=None, ge=1)


def validate_idempotency_key(key: str) -> str:
    if not isinstance(key, str) or not _IDEM_KEY_RE.match(key):
        raise ExecutionValidationError("Invalid idempotency_key format")
    return key
