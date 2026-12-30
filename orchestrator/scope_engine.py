"""Centralized authorization, scope validation, and approval policy engine.

Security boundary:
- Enforced strictly in deterministic application code outside any AI model.
- Rejects public/global IP ranges and arbitrary network scanning targets.
- Distinguishes unverified research hypotheses from confirmed findings.
- Performs no network activity, subprocess calls, or Docker interaction.
"""

from datetime import datetime
import ipaddress
import json
import re

try:
    from .app.database import parse_utc, utc_now
    from .kill_switch import get_system_state
except ImportError:
    from app.database import parse_utc, utc_now
    from kill_switch import get_system_state

ALLOWED_ENVIRONMENT_TYPES = {
    "isolated_docker",
    "local_vm",
    "internal_lab",
    "ctf_sandbox",
}

ALLOWED_LAB_STATUSES = {"active", "inactive", "archived"}

ALLOWED_TARGET_TYPES = {
    "web_app",
    "network_service",
    "file_server",
    "api",
    "ctf_machine",
    "other",
}

ALLOWED_TARGET_STATUSES = {"active", "inactive", "decommissioned"}

ALLOWED_PROTOCOLS = {"http", "https", "tcp", "udp", "ssh", "ftp", "other"}

ALLOWED_VERSION_SOURCES = {
    "manual",
    "config",
    "banner",
    "package_metadata",
    "unknown",
}

ALLOWED_SCOPE_STATUSES = {"active", "revoked"}

ALLOWED_APPROVAL_STATUSES = {"pending", "approved", "rejected", "expired", "revoked"}

ALLOWED_HYPOTHESIS_CATEGORIES = {
    "RCE",
    "SSRF",
    "Arbitrary File Read",
    "Arbitrary File Upload",
    "Authentication Bypass",
    "Authorization Bypass",
    "Path Traversal",
    "Information Disclosure",
    "Other",
}

ALLOWED_RESEARCH_STATUSES = {
    "proposed",
    "under_investigation",
    "test_planned",
    "requires_approval",
    "confirmed",
    "rejected",
    "inconclusive",
}

ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}

_INTERNAL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ACTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_:-]{1,63}$")


def validate_internal_network(value: str) -> str:
    """Allow only private/loopback/link-local CIDRs or safe internal network names."""
    text = value.strip()
    if not text:
        raise ValueError("Network identifier cannot be blank")

    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid network CIDR: {text!r}") from exc
        if net.prefixlen == 0 or not (net.is_private or net.is_loopback or net.is_link_local):
            raise ValueError("Public or unrestricted IP ranges are not allowed")
        return str(net)

    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        if not _INTERNAL_NAME_RE.match(text):
            raise ValueError(f"Invalid internal network identifier: {text!r}")
        return text

    if not (addr.is_private or addr.is_loopback or addr.is_link_local):
        raise ValueError("Public IP addresses are not allowed")
    return str(addr)


def validate_target_host(host: str) -> str:
    """Allow private/loopback IPs or internal hostnames; reject global public IPs."""
    text = host.strip()
    if not text or len(text) > 128:
        raise ValueError("Invalid host identifier")
    if any(ch in text for ch in (" ", "/", "\\", "\x00")):
        raise ValueError("Host identifier must not contain paths or spaces")

    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        if not _INTERNAL_NAME_RE.match(text):
            raise ValueError(f"Invalid host identifier: {text!r}")
        return text

    if addr.is_global or addr.is_unspecified or addr.is_multicast:
        raise ValueError("Public or unspecified IP addresses are not permitted as lab targets")
    return str(addr)


def validate_action_list(actions: list[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in actions:
        if not isinstance(raw, str):
            raise ValueError("Action entries must be strings")
        action = raw.strip().lower()
        if not _ACTION_NAME_RE.match(action):
            raise ValueError(f"Invalid action identifier: {raw!r}")
        if action not in seen:
            cleaned.append(action)
            seen.add(action)
    return cleaned


def validate_evidence_reference(raw_ref: str | None) -> str | None:
    if raw_ref is None:
        return None
    text = raw_ref.strip()
    if not text:
        return None
    if "\x00" in text or "\\" in text or text.startswith("/"):
        raise ValueError("Evidence reference must be a relative path or artifact ID")
    if len(text) >= 2 and text[1] == ":" and text[0].isalpha():
        raise ValueError("Windows drive paths are not allowed in evidence references")
    if ".." in text.split("/"):
        raise ValueError("Path traversal is not allowed in evidence references")
    if len(text) > 256:
        raise ValueError("Evidence reference exceeds max length")
    return text


def _parse_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return []
    if not isinstance(parsed, list):
        return []
    return [str(item).strip().lower() for item in parsed if isinstance(item, str)]


def validate_scope_request(
    conn,
    *,
    scope_id: int,
    target_id: int,
    operation: str,
    request_count: int = 1,
    approval_id: int | None = None,
    now: datetime | None = None,
) -> dict:
    """Deterministically validate whether an operation is authorized by scope & approval.

    Checks all 9 mandatory gates:
      1. Lab exists
      2. Lab is active
      3. Target exists and belongs to lab
      4. Target is active
      5. Scope exists, matches lab/target, and is active
      6. Scope has not expired
      7. Operation is permitted and not prohibited
      8. Request budget is not exceeded
      9. Required human approval is granted and unexpired
    """
    current_time = now if now is not None else utc_now()
    op = (operation or "").strip().lower()

    def deny(reason_code: str, message: str, **extra) -> dict:
        return {
            "allowed": False,
            "reason_code": reason_code,
            "message": message,
            "scope_id": scope_id,
            "target_id": target_id,
            "operation": op,
            **extra,
        }

    if request_count < 1:
        return deny("invalid_request_count", "request_count must be at least 1")

    # 0. Global kill switch check (fails closed if stopped or state invalid).
    has_sys_ctrl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_control'"
    ).fetchone()
    if has_sys_ctrl is not None:
        sys_state = get_system_state(conn=conn)
        if sys_state["stopped"]:
            return deny(
                "system_stopped",
                f"Global kill switch is active: {sys_state['reason'] or 'stopped'}",
            )

    scope = conn.execute(
        "SELECT * FROM lab_scope WHERE id = ?",
        (scope_id,),
    ).fetchone()
    if scope is None:
        return deny("scope_not_found", "Authorization scope does not exist")

    lab_id = scope["lab_id"]

    # 1 & 2. Lab exists and is active.
    lab = conn.execute("SELECT id, status FROM labs WHERE id = ?", (lab_id,)).fetchone()
    if lab is None:
        return deny("lab_not_found", "Lab does not exist", lab_id=lab_id)
    if lab["status"] != "active":
        return deny("lab_inactive", f"Lab is not active (status={lab['status']})", lab_id=lab_id)

    # 3 & 4. Target exists, belongs to lab, and is active.
    target = conn.execute(
        "SELECT id, lab_id, status FROM lab_targets WHERE id = ?",
        (target_id,),
    ).fetchone()
    if target is None:
        return deny("target_not_found", "Target does not exist", lab_id=lab_id)
    if target["lab_id"] != lab_id:
        return deny(
            "target_lab_mismatch",
            "Target does not belong to the scope's lab",
            lab_id=lab_id,
        )
    if target["status"] != "active":
        return deny(
            "target_inactive",
            f"Target is not active (status={target['status']})",
            lab_id=lab_id,
        )

    # 5. Scope active and matches target (if target-specific).
    if scope["status"] != "active":
        return deny(
            "scope_inactive",
            f"Authorization scope is not active (status={scope['status']})",
            lab_id=lab_id,
        )
    if scope["target_id"] is not None and scope["target_id"] != target_id:
        return deny(
            "scope_target_mismatch",
            "Authorization scope does not apply to this target",
            lab_id=lab_id,
        )

    # 6. Scope expiration (fail closed on missing/malformed timestamp).
    expires_at = parse_utc(scope["expires_at"])
    if expires_at is None or expires_at <= current_time:
        return deny("scope_expired", "Authorization scope has expired", lab_id=lab_id)

    # 7. Permitted / prohibited actions.
    permitted = set(_parse_json_list(scope["permitted_actions"]))
    prohibited = set(_parse_json_list(scope["prohibited_actions"]))
    if op in prohibited:
        return deny(
            "operation_prohibited",
            f"Operation '{op}' is explicitly prohibited by scope",
            lab_id=lab_id,
        )
    if op not in permitted:
        return deny(
            "operation_not_permitted",
            f"Operation '{op}' is not in scope permitted_actions",
            lab_id=lab_id,
        )

    # 8. Request budget.
    max_requests = int(scope["max_requests"])
    used_requests = int(scope["requests_used"] or 0)
    remaining = max_requests - used_requests
    if request_count > remaining:
        return deny(
            "request_budget_exceeded",
            f"Requested {request_count} request(s), only {max(0, remaining)} remaining in scope budget",
            lab_id=lab_id,
            requests_remaining=max(0, remaining),
        )

    # 9. Human approval gate.
    approval_required = bool(scope["approval_required"])
    matched_approval_id = None
    if approval_required:
        if approval_id is not None:
            approval = conn.execute(
                """SELECT * FROM approvals
                   WHERE id = ? AND lab_id = ? AND target_id = ? AND requested_operation = ?""",
                (approval_id, lab_id, target_id, op),
            ).fetchone()
            if approval is None:
                return deny(
                    "approval_required",
                    "No matching approval record found for this lab, target, and operation",
                    lab_id=lab_id,
                    approval_required=True,
                )
        else:
            approval = conn.execute(
                """SELECT * FROM approvals
                   WHERE lab_id = ? AND target_id = ? AND requested_operation = ?
                   ORDER BY id DESC LIMIT 1""",
                (lab_id, target_id, op),
            ).fetchone()
            if approval is None:
                return deny(
                    "approval_required",
                    f"Human approval is required before executing '{op}'",
                    lab_id=lab_id,
                    approval_required=True,
                )

        if approval["status"] != "approved":
            return deny(
                "approval_not_granted",
                f"Approval record is not approved (status={approval['status']})",
                lab_id=lab_id,
                approval_required=True,
                approval_id=approval["id"],
            )

        approval_exp = parse_utc(approval["expires_at"])
        if approval_exp is None or approval_exp <= current_time:
            return deny(
                "approval_expired",
                "Human approval has expired",
                lab_id=lab_id,
                approval_required=True,
                approval_id=approval["id"],
            )

        matched_approval_id = approval["id"]

    return {
        "allowed": True,
        "reason_code": None,
        "message": "Operation is authorized by active scope",
        "scope_id": scope_id,
        "lab_id": lab_id,
        "target_id": target_id,
        "operation": op,
        "approval_required": approval_required,
        "approval_id": matched_approval_id,
        "requests_remaining": remaining,
        "max_execution_seconds": int(scope["max_execution_seconds"]),
    }
