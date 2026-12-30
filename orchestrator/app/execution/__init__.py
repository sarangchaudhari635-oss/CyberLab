"""Controlled Execution and Evidence Verification Engine (Milestone 5)."""

from .broker import ExecutionBroker
from .ctf_executor import CTFExecutor
from .evidence import EvidenceStore
from .models import (
    EXECUTION_STATES,
    VERIFICATION_STATUSES,
    ExecutionCancelRequest,
    ExecutionError,
    ExecutionIntegrityError,
    ExecutionKillSwitchError,
    ExecutionNotFoundError,
    ExecutionPolicyError,
    ExecutionRepeatRequest,
    ExecutionRequestInput,
    ExecutionValidationError,
    compute_request_hash,
)
from .recovery import recover_expired_executions
from .registry import APPROVED_CTF_PROGRAMS, OPERATION_REGISTRY, get_operation_spec, validate_operation_parameters
from .research_executor import ResearchExecutor
from .verification import VerificationEngine

__all__ = [
    "APPROVED_CTF_PROGRAMS", "EXECUTION_STATES", "OPERATION_REGISTRY", "VERIFICATION_STATUSES",
    "CTFExecutor", "EvidenceStore", "ExecutionBroker", "ExecutionCancelRequest", "ExecutionError",
    "ExecutionIntegrityError", "ExecutionKillSwitchError", "ExecutionNotFoundError", "ExecutionPolicyError",
    "ExecutionRequestInput", "ExecutionValidationError", "ResearchExecutor", "VerificationEngine",
    "compute_request_hash", "get_operation_spec", "recover_expired_executions", "validate_operation_parameters",
]
