"""Deterministic network policy enforcement for authorized lab targets.

Protections:
- Blocks global/public, unspecified, and multicast IP addresses.
- Resolves hostnames immediately before connection and pins the validated IP
  to defeat DNS rebinding (TOCTOU) attacks.
- Enforces permitted ports, permitted protocols, and scope `allowed_networks` CIDRs.
- Prevents unapproved redirects (callers must NOT auto-follow HTTP redirects).
- Redacts credentials, tokens, and session cookies from captured headers/metadata.
"""

import ipaddress
import json
import socket

from ...scope_engine import validate_target_host
from .models import ExecutionPolicyError

_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-worker-token",
    "x-operator-token",
    "x-auth-token",
}


def sanitize_headers(headers: list[tuple[str, str]] | dict) -> dict[str, str]:
    """Return bounded, redacted HTTP headers with secrets stripped."""
    items = headers.items() if isinstance(headers, dict) else headers
    cleaned: dict[str, str] = {}
    for raw_k, raw_v in items:
        key = str(raw_k).strip()
        if not key:
            continue
        if key.lower() in _SENSITIVE_HEADERS:
            cleaned[key] = "[REDACTED]"
        else:
            cleaned[key] = str(raw_v)[:256]
        if len(cleaned) >= 40:
            break
    return cleaned


def get_target_permitted_ports(target: dict) -> list[int]:
    raw = target.get("permitted_ports_json")
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list) and parsed:
                return [int(p) for p in parsed if isinstance(p, int) and 1 <= p <= 65535]
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    port = target.get("port")
    if isinstance(port, int) and 1 <= port <= 65535:
        return [port]
    proto = (target.get("protocol") or "http").strip().lower()
    if proto == "https":
        return [443]
    if proto == "http":
        return [80]
    return []


def get_target_permitted_protocols(target: dict) -> list[str]:
    raw = target.get("permitted_protocols_json")
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list) and parsed:
                return [str(p).strip().lower() for p in parsed if isinstance(p, str)]
        except (TypeError, json.JSONDecodeError):
            pass
    proto = target.get("protocol")
    if isinstance(proto, str) and proto.strip():
        return [proto.strip().lower()]
    return ["http"]


def _parse_allowed_cidrs(allowed_networks: list[str] | str | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    if not allowed_networks:
        return []
    raw_list = allowed_networks
    if isinstance(allowed_networks, str):
        try:
            raw_list = json.loads(allowed_networks)
        except (TypeError, json.JSONDecodeError):
            return []
    cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw_list:
        if isinstance(item, str) and "/" in item:
            try:
                cidrs.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError:
                continue
    return cidrs


def _is_ip_allowed(addr_str: str, cidrs: list) -> tuple[bool, str | None]:
    try:
        addr = ipaddress.ip_address(addr_str)
    except ValueError:
        return False, "invalid_resolved_ip"

    if addr.is_global or addr.is_unspecified or addr.is_multicast:
        return False, "public_or_unspecified_ip_forbidden"

    if not (addr.is_private or addr.is_loopback or addr.is_link_local):
        return False, "non_private_ip_forbidden"

    if cidrs and not any(addr in net for net in cidrs):
        return False, "ip_outside_allowed_networks"

    return True, None


def validate_safe_url_path(raw_path: str | None) -> str:
    """Validate an HTTP request path on a registered target (no scheme/host override)."""
    if raw_path is None or not str(raw_path).strip():
        return "/"
    path = str(raw_path).strip()
    if "\x00" in path or "\r" in path or "\n" in path or "\\" in path:
        raise ExecutionPolicyError("Invalid characters in request path", reason_code="invalid_path")
    if "://" in path or path.startswith("//"):
        raise ExecutionPolicyError("Full URLs or protocol-relative redirects are not permitted", reason_code="arbitrary_destination_forbidden")
    if not path.startswith("/"):
        path = "/" + path
    if ".." in path.split("?", 1)[0].split("/"):
        raise ExecutionPolicyError("Path traversal is not permitted in request path", reason_code="path_traversal_forbidden")
    return path[:256]


def resolve_and_validate_target(
    target: dict,
    *,
    allowed_networks: list[str] | str | None = None,
    port_override: int | None = None,
    protocol_override: str | None = None,
    resolver=None,
) -> dict:
    """Validate target host, port, protocol, and resolve DNS to a pinned private IP.

    Uses `socket.getaddrinfo` (or injectable `resolver` in tests) immediately
    before connection to prevent DNS rebinding to public/out-of-scope addresses.
    """
    try:
        host = validate_target_host(str(target["host_identifier"]))
    except ValueError as exc:
        raise ExecutionPolicyError(str(exc), reason_code="public_or_invalid_host") from exc
    permitted_ports = get_target_permitted_ports(target)
    permitted_protocols = get_target_permitted_protocols(target)

    port = port_override if port_override is not None else (permitted_ports[0] if permitted_ports else None)
    if port is None or port not in permitted_ports:
        raise ExecutionPolicyError(
            f"Port {port!r} is not in target permitted_ports {permitted_ports}",
            reason_code="port_not_permitted",
        )

    protocol = (protocol_override or (permitted_protocols[0] if permitted_protocols else "http")).strip().lower()
    if protocol not in permitted_protocols:
        raise ExecutionPolicyError(
            f"Protocol {protocol!r} is not in target permitted_protocols {permitted_protocols}",
            reason_code="protocol_not_permitted",
        )

    cidrs = _parse_allowed_cidrs(allowed_networks)

    # Check literal IP directly or resolve hostname via DNS.
    try:
        literal = ipaddress.ip_address(host)
        resolved_ips = [str(literal)]
    except ValueError:
        resolve_fn = resolver or socket.getaddrinfo
        try:
            infos = resolve_fn(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ExecutionPolicyError(
                f"Hostname resolution failed for registered target '{host}'",
                reason_code="dns_resolution_failed",
            ) from exc
        resolved_ips = []
        for info in infos:
            ip_str = info[4][0]
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)
        if not resolved_ips:
            raise ExecutionPolicyError(
                f"Hostname '{host}' resolved to no addresses",
                reason_code="dns_resolution_empty",
            )

    # Every resolved address MUST pass policy (blocks dual-A-record / DNS rebinding).
    for ip_str in resolved_ips:
        ok, err_code = _is_ip_allowed(ip_str, cidrs)
        if not ok:
            raise ExecutionPolicyError(
                f"Resolved address '{ip_str}' for '{host}' violates network policy ({err_code})",
                reason_code=err_code or "out_of_scope_ip",
                details={"host": host, "resolved_ip": ip_str},
            )

    return {
        "host": host,
        "pinned_ip": resolved_ips[0],
        "resolved_ips": resolved_ips,
        "port": port,
        "protocol": protocol,
    }


def validate_redirect_location(location: str | None, pinned_host: str, pinned_port: int, pinned_protocol: str) -> dict:
    """Never follow redirects; classify whether `Location` stays within target origin."""
    if not location:
        return {"present": False, "blocked": False, "same_origin": True, "location": None}
    loc = str(location).strip()[:256]
    if loc.startswith("/") and not loc.startswith("//"):
        return {"present": True, "blocked": True, "same_origin": True, "location": loc}
    return {
        "present": True,
        "blocked": True,
        "same_origin": False,
        "location": loc,
        "reason": "cross_origin_redirect_blocked",
    }
