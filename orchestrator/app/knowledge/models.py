"""Validation models, allowlisted vault mappings, and secret screening."""

import re
from pydantic import BaseModel, Field

RECORD_TYPE_DIRS: dict[str, tuple[str, str]] = {
    "ctf_challenge": ("CTF Research/Challenges", "ctf"),
    "ctf_technique": ("CTF Research/Techniques", "tech"),
    "ctf_writeup": ("CTF Research/Writeups", "writeup"),
    "ctf_finding": ("CTF Research/Findings", "ctffind"),
    "vuln_product": ("Vulnerability Research/Products", "prod"),
    "vuln_target": ("Vulnerability Research/Targets", "tgt"),
    "vuln_hypothesis": ("Vulnerability Research/Hypotheses", "hyp"),
    "vuln_test_plan": ("Vulnerability Research/Test Plans", "plan"),
    "vuln_finding": ("Vulnerability Research/Findings", "vfind"),
    "vuln_report": ("Vulnerability Research/Reports", "vrep"),
    "agent_execution": ("History", "exec"),
    "knowledge_note": ("Knowledge", "note"),
    "report": ("Reports", "rep"),
}

VULN_RECORD_TYPES = {"vuln_hypothesis", "vuln_test_plan", "vuln_finding", "vuln_report"}
ALLOWED_RESEARCH_STATUSES = {
    "proposed", "planned", "approved", "tested", "confirmed", "rejected", "inconclusive",
}
ALLOWED_GENERAL_STATUSES = ALLOWED_RESEARCH_STATUSES | {
    "active", "draft", "archived", "completed", "failed", "blocked", "unverified", "verified",
}
ALLOWED_LINK_TARGET_TYPES = {
    "knowledge_record", "task", "challenge", "lab", "target",
    "hypothesis", "finding", "analysis_run", "approval", "scope",
}
ALLOWED_RELATIONS = {
    "relates_to", "uses_technique", "derived_from", "references", "evidence_for",
    "writeup_for", "tests", "targets", "produced_by", "supersedes",
}

MAX_BODY_CHARS = 65536
MAX_METADATA_KEYS = 40
MAX_TAGS = 25
MAX_LINKS = 50

_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_SAFE_ENTITY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_RECORD_ID_RE = re.compile(r"^k-[a-z]{2,8}-[0-9a-f]{12}$")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    (
        "env_secret_assignment",
        re.compile(
            r"(?im)^\s*(?:WORKER_API_TOKEN|OPERATOR_API_TOKEN|API_KEY|SECRET_KEY|PASSWORD|ACCESS_TOKEN)\s*[:=]\s*['\"]?[^\s'\"]{8,}"
        ),
    ),
)

_FORBIDDEN_METADATA_KEYS = {
    "password", "passwd", "api_token", "worker_api_token",
    "operator_api_token", "secret", "client_secret", "private_key", "access_token",
}


class KnowledgeError(Exception):
    """Base error for knowledge subsystem failures."""


class KnowledgeValidationError(KnowledgeError):
    """Raised when record metadata, type, status, or links fail validation."""


class KnowledgeSecurityError(KnowledgeError):
    """Raised when path confinement or secret-screening policies are violated."""


class KnowledgeNotFoundError(KnowledgeError):
    """Raised when a requested knowledge record does not exist."""


class KnowledgeConflictError(KnowledgeError):
    """Raised on overwrite or optimistic version conflict."""


class KnowledgeLinkInput(BaseModel):
    target_type: str = Field(min_length=1, max_length=32)
    target_id: str = Field(min_length=1, max_length=128)
    relation: str = Field(default="relates_to", min_length=1, max_length=32)


class KnowledgeCreateRequest(BaseModel):
    record_type: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=160)
    body: str = Field(default="", max_length=MAX_BODY_CHARS)
    status: str | None = Field(default=None, max_length=32)
    category: str | None = Field(default=None, max_length=64)
    tags: list[str] = Field(default_factory=list, max_length=MAX_TAGS)
    metadata: dict[str, str | int | float | bool | None | list[str]] = Field(default_factory=dict)
    links: list[KnowledgeLinkInput] = Field(default_factory=list, max_length=MAX_LINKS)


class KnowledgeUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=160)
    body: str | None = Field(default=None, max_length=MAX_BODY_CHARS)
    status: str | None = Field(default=None, max_length=32)
    category: str | None = Field(default=None, max_length=64)
    tags: list[str] | None = Field(default=None, max_length=MAX_TAGS)
    metadata: dict[str, str | int | float | bool | None | list[str]] | None = None
    links: list[KnowledgeLinkInput] | None = Field(default=None, max_length=MAX_LINKS)
    expected_version: int | None = Field(default=None, ge=1)


def validate_record_id(record_id: str) -> str:
    if not isinstance(record_id, str) or not _RECORD_ID_RE.match(record_id):
        raise KnowledgeValidationError("Invalid knowledge record_id format")
    return record_id


def validate_record_type(record_type: str) -> str:
    rt = (record_type or "").strip().lower()
    if rt not in RECORD_TYPE_DIRS:
        raise KnowledgeValidationError(f"Unsupported record_type: {record_type!r}")
    return rt


def validate_status(record_type: str, status: str | None) -> str:
    if status is None or not status.strip():
        return "proposed" if record_type in VULN_RECORD_TYPES or record_type == "ctf_challenge" else "active"
    cleaned = status.strip().lower()
    allowed = ALLOWED_RESEARCH_STATUSES if record_type in VULN_RECORD_TYPES else ALLOWED_GENERAL_STATUSES
    if cleaned not in allowed:
        raise KnowledgeValidationError(f"Invalid status {status!r} for record_type {record_type!r}")
    return cleaned


def validate_tags(tags: list[str]) -> list[str]:
    if len(tags) > MAX_TAGS:
        raise KnowledgeValidationError(f"Too many tags (max {MAX_TAGS})")
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in tags:
        tag = str(raw).strip().lower()
        if not _TAG_RE.match(tag):
            raise KnowledgeValidationError(f"Invalid tag: {raw!r}")
        if tag not in seen:
            cleaned.append(tag)
            seen.add(tag)
    return cleaned


def validate_metadata(metadata: dict) -> dict:
    if not isinstance(metadata, dict):
        raise KnowledgeValidationError("metadata must be a JSON object")
    if len(metadata) > MAX_METADATA_KEYS:
        raise KnowledgeValidationError(f"Too many metadata keys (max {MAX_METADATA_KEYS})")
    cleaned: dict = {}
    for raw_k, value in metadata.items():
        key = str(raw_k).strip().lower()
        if not re.match(r"^[a-z][a-z0-9_]{0,47}$", key):
            raise KnowledgeValidationError(f"Invalid metadata key: {raw_k!r}")
        if key in _FORBIDDEN_METADATA_KEYS:
            raise KnowledgeSecurityError(f"Sensitive metadata key is not allowed: {key!r}")
        if isinstance(value, list):
            if len(value) > 50 or not all(isinstance(v, str) and len(v) <= 256 for v in value):
                raise KnowledgeValidationError(f"Metadata list {key!r} must contain <=50 short strings")
            cleaned[key] = list(value)
        elif value is None or isinstance(value, (bool, int, float)):
            cleaned[key] = value
        elif isinstance(value, str):
            if len(value) > 1000:
                raise KnowledgeValidationError(f"Metadata string {key!r} exceeds 1000 chars")
            cleaned[key] = value
        else:
            raise KnowledgeValidationError(f"Unsupported metadata value type for {key!r}")
    return cleaned


def validate_links(links: list[KnowledgeLinkInput]) -> list[dict]:
    if len(links) > MAX_LINKS:
        raise KnowledgeValidationError(f"Too many links (max {MAX_LINKS})")
    cleaned: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for link in links:
        ttype = link.target_type.strip().lower()
        tid = link.target_id.strip()
        rel = link.relation.strip().lower()
        if ttype not in ALLOWED_LINK_TARGET_TYPES:
            raise KnowledgeValidationError(f"Unsupported link target_type: {ttype!r}")
        if not _SAFE_ENTITY_ID_RE.match(tid) or ".." in tid:
            raise KnowledgeValidationError(f"Invalid link target_id: {tid!r}")
        if rel not in ALLOWED_RELATIONS:
            raise KnowledgeValidationError(f"Unsupported link relation: {rel!r}")
        key = (ttype, tid, rel)
        if key not in seen:
            cleaned.append({"target_type": ttype, "target_id": tid, "relation": rel})
            seen.add(key)
    return cleaned


def screen_for_secrets(text: str, *, context: str = "content") -> None:
    if not text:
        return
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            raise KnowledgeSecurityError(
                f"Potential secret detected ({name}) in {context}; refusing to write to vault"
            )


def enforce_research_evidence_rules(record_type: str, status: str, metadata: dict) -> None:
    if record_type == "vuln_hypothesis" and status == "confirmed":
        raise KnowledgeValidationError(
            "Hypotheses cannot be marked 'confirmed' directly; create a finding with evidence"
        )
    if record_type in {"vuln_finding", "ctf_finding"} and status == "confirmed":
        ev = metadata.get("evidence_references") or metadata.get("evidence_reference")
        verified = metadata.get("verified_flag_status")
        if record_type == "vuln_finding" and not ev:
            raise KnowledgeValidationError(
                "Confirmed vulnerability findings require 'evidence_references' metadata"
            )
        if record_type == "ctf_finding" and not (ev or verified == "verified"):
            raise KnowledgeValidationError(
                "Confirmed CTF findings require 'evidence_references' or verified_flag_status='verified'"
            )
