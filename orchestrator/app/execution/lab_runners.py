"""Bounded, non-destructive active verification runners for authorized lab targets.

Security guarantees:
- Connects ONLY to the pinned private/loopback IP returned by `network_policy`.
- Preserves original hostname solely for HTTP `Host` header / TLS SNI.
- NEVER follows HTTP redirects (blocks redirect-based scope bypass).
- NEVER disables TLS certificate verification.
- NEVER persists plaintext passwords, tokens, API keys, or session cookies.
- Bounds connection timeout, body read size, and captured header count.
"""

from datetime import datetime, timezone
import hashlib
import http.client
import os
import re
import socket
import ssl
import time
from urllib.parse import quote, urlencode

from .models import ExecutionPolicyError
from .network_policy import (
    resolve_and_validate_target,
    sanitize_headers,
    validate_redirect_location,
    validate_safe_url_path,
)

RUNNER_VERSION = "lab-runners-v1.0.0"

# Predefined harmless, non-destructive input-validation probes (no cmd/SQLi/XSS exec payloads).
PROBE_LIBRARY: dict[str, str] = {
    "benign_marker": "cyberplat_probe_123",
    "angle_brackets": "<probe_tag>",
    "quote_char": "probe'test",
    "unicode_norm": "probe_\u00e9",
}

_CANARY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_TEST_ACCOUNT_REF_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,47}$")
_PARAM_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,47}$")
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _bounded_http_request(
    *,
    pinned_ip: str,
    host_header: str,
    port: int,
    protocol: str,
    method: str,
    path: str,
    timeout_seconds: int,
    max_output_bytes: int,
    extra_headers: dict[str, str] | None = None,
) -> dict:
    """Execute one HTTP/HTTPS request directly against `pinned_ip` without following redirects."""
    timeout = max(1, min(int(timeout_seconds), 10))
    headers = {"Host": host_header, "User-Agent": f"CyberPlatformVerifier/{RUNNER_VERSION}", "Connection": "close"}
    if extra_headers:
        headers.update(extra_headers)

    conn: http.client.HTTPConnection | None = None
    start = time.monotonic()
    try:
        if protocol == "https":
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(pinned_ip, port=port, timeout=timeout, context=ctx)
            # Ensure SNI carries original hostname while TCP connects to pinned IP.
            raw_sock = socket.create_connection((pinned_ip, port), timeout=timeout)
            try:
                conn.sock = ctx.wrap_socket(raw_sock, server_hostname=host_header)
            except BaseException:
                raw_sock.close()
                raise
        else:
            conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=timeout)

        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        raw_body = resp.read(max_output_bytes + 1)
        truncated = len(raw_body) > max_output_bytes
        if truncated:
            raw_body = raw_body[:max_output_bytes]

        resp_headers = resp.getheaders()
        sanitized = sanitize_headers(resp_headers)
        location = resp.getheader("Location")
        redirect_info = validate_redirect_location(location, host_header, port, protocol)
        elapsed_ms = max(0, int((time.monotonic() - start) * 1000))

        return {
            "ok": True,
            "status_code": resp.status,
            "reason": str(resp.reason or "")[:64],
            "headers": sanitized,
            "body_bytes": raw_body,
            "body_size": len(raw_body),
            "body_truncated": truncated,
            "body_sha256": hashlib.sha256(raw_body).hexdigest(),
            "redirect": redirect_info,
            "is_redirect": resp.status in _REDIRECT_STATUSES,
            "elapsed_ms": elapsed_ms,
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def run_http_header_check(*, target: dict, parameters: dict, allowed_networks, timeout_seconds: int, max_output_bytes: int, resolver=None) -> dict:
    endpoint = resolve_and_validate_target(target, allowed_networks=allowed_networks, resolver=resolver)
    if endpoint["protocol"] not in {"http", "https"}:
        raise ExecutionPolicyError("http_header_check requires http or https protocol", reason_code="protocol_not_permitted")
    path = validate_safe_url_path(parameters.get("path"))
    method = str(parameters.get("method") or "GET").upper()
    if method not in {"GET", "HEAD", "OPTIONS"}:
        method = "GET"

    resp = _bounded_http_request(
        pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
        protocol=endpoint["protocol"], method=method, path=path,
        timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes,
    )
    security_headers = {
        h: resp["headers"].get(h)
        for h in (
            "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
            "X-Content-Type-Options", "Referrer-Policy", "Server", "X-Powered-By",
        )
        if h in resp["headers"]
    }
    return {
        "success": True,
        "exit_status": 0,
        "worker_id": "lab-runner-http",
        "runner_version": RUNNER_VERSION,
        "diagnostics": {
            "operation": "http_header_check",
            "runner_version": RUNNER_VERSION,
            "target_host": endpoint["host"],
            "pinned_ip": endpoint["pinned_ip"],
            "port": endpoint["port"],
            "protocol": endpoint["protocol"],
            "method": method,
            "path": path,
            "status_code": resp["status_code"],
            "headers": resp["headers"],
            "security_headers": security_headers,
            "body_size": resp["body_size"],
            "body_truncated": resp["body_truncated"],
            "body_sha256": resp["body_sha256"],
            "redirect": resp["redirect"],
            "elapsed_ms": resp["elapsed_ms"],
        },
        "verification_criteria_met": False,
        "reproducible": True,
    }


def run_tls_config_check(*, target: dict, parameters: dict, allowed_networks, timeout_seconds: int, max_output_bytes: int, resolver=None) -> dict:
    endpoint = resolve_and_validate_target(target, allowed_networks=allowed_networks, resolver=resolver)
    server_name = str(parameters.get("server_name") or endpoint["host"]).strip()[:128]
    if server_name != endpoint["host"]:
        raise ExecutionPolicyError("TLS server_name override must match registered target host", reason_code="arbitrary_destination_forbidden")

    timeout = max(1, min(int(timeout_seconds), 10))
    ctx = ssl.create_default_context()
    start = time.monotonic()
    raw_sock = None
    try:
        raw_sock = socket.create_connection((endpoint["pinned_ip"], endpoint["port"]), timeout=timeout)
        with ctx.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
            cert = tls_sock.getpeercert() or {}
            cipher = tls_sock.cipher()
            tls_version = tls_sock.version()
            not_after = cert.get("notAfter")
            expires_in_days = None
            if not_after:
                try:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    expires_in_days = (exp_dt - datetime.now(timezone.utc)).days
                except ValueError:
                    pass
            return {
                "success": True,
                "exit_status": 0,
                "worker_id": "lab-runner-tls",
                "runner_version": RUNNER_VERSION,
                "diagnostics": {
                    "operation": "tls_config_check",
                    "runner_version": RUNNER_VERSION,
                    "target_host": endpoint["host"],
                    "pinned_ip": endpoint["pinned_ip"],
                    "port": endpoint["port"],
                    "cert_verified": True,
                    "tls_version": tls_version,
                    "cipher_name": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher and len(cipher) >= 3 else None,
                    "subject": str(cert.get("subject", ""))[:256],
                    "issuer": str(cert.get("issuer", ""))[:256],
                    "not_before": cert.get("notBefore"),
                    "not_after": not_after,
                    "expires_in_days": expires_in_days,
                    "elapsed_ms": max(0, int((time.monotonic() - start) * 1000)),
                },
                "verification_criteria_met": False,
                "reproducible": True,
            }
    except ssl.SSLCertVerificationError as exc:
        # Never weaken TLS settings; record verification failure cleanly.
        return {
            "success": True,
            "exit_status": 0,
            "worker_id": "lab-runner-tls",
            "runner_version": RUNNER_VERSION,
            "diagnostics": {
                "operation": "tls_config_check",
                "runner_version": RUNNER_VERSION,
                "target_host": endpoint["host"],
                "pinned_ip": endpoint["pinned_ip"],
                "port": endpoint["port"],
                "cert_verified": False,
                "verification_error": str(getattr(exc, "verify_message", None) or str(exc) or "certificate verification failed")[:256],
                "elapsed_ms": max(0, int((time.monotonic() - start) * 1000)),
            },
            "verification_criteria_met": False,
            "reproducible": True,
        }
    finally:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


def run_service_version_check(*, target: dict, parameters: dict, allowed_networks, timeout_seconds: int, max_output_bytes: int, resolver=None) -> dict:
    endpoint = resolve_and_validate_target(target, allowed_networks=allowed_networks, resolver=resolver)
    if endpoint["protocol"] in {"http", "https"}:
        path = validate_safe_url_path(parameters.get("path"))
        resp = _bounded_http_request(
            pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
            protocol=endpoint["protocol"], method="HEAD", path=path,
            timeout_seconds=timeout_seconds, max_output_bytes=min(max_output_bytes, 4096),
        )
        banner = {k: resp["headers"][k] for k in ("Server", "X-Powered-By") if k in resp["headers"]}
        return {
            "success": True,
            "exit_status": 0,
            "worker_id": "lab-runner-service",
            "runner_version": RUNNER_VERSION,
            "diagnostics": {
                "operation": "service_version_check",
                "runner_version": RUNNER_VERSION,
                "target_host": endpoint["host"],
                "pinned_ip": endpoint["pinned_ip"],
                "port": endpoint["port"],
                "protocol": endpoint["protocol"],
                "status_code": resp["status_code"],
                "service_headers": banner,
                "elapsed_ms": resp["elapsed_ms"],
            },
            "verification_criteria_met": False,
            "reproducible": True,
        }

    # Passive banner grab on explicitly permitted non-HTTP port only (no port scanning).
    timeout = max(1, min(int(timeout_seconds), 5))
    start = time.monotonic()
    with socket.create_connection((endpoint["pinned_ip"], endpoint["port"]), timeout=timeout) as sock:
        sock.settimeout(timeout)
        try:
            data = sock.recv(512)
        except socket.timeout:
            data = b""
    banner_text = data.decode("utf-8", errors="replace").strip()[:256]
    return {
        "success": True,
        "exit_status": 0,
        "worker_id": "lab-runner-service",
        "runner_version": RUNNER_VERSION,
        "diagnostics": {
            "operation": "service_version_check",
            "runner_version": RUNNER_VERSION,
            "target_host": endpoint["host"],
            "pinned_ip": endpoint["pinned_ip"],
            "port": endpoint["port"],
            "protocol": endpoint["protocol"],
            "banner": banner_text,
            "banner_bytes": len(data),
            "elapsed_ms": max(0, int((time.monotonic() - start) * 1000)),
        },
        "verification_criteria_met": False,
        "reproducible": True,
    }


def run_auth_boundary_check(*, target: dict, parameters: dict, allowed_networks, timeout_seconds: int, max_output_bytes: int, resolver=None) -> dict:
    endpoint = resolve_and_validate_target(target, allowed_networks=allowed_networks, resolver=resolver)
    if endpoint["protocol"] not in {"http", "https"}:
        raise ExecutionPolicyError("auth_boundary_check requires http or https protocol", reason_code="protocol_not_permitted")
    path = validate_safe_url_path(parameters.get("path"))
    acct_ref = str(parameters.get("test_account_ref") or "").strip()

    unauth = _bounded_http_request(
        pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
        protocol=endpoint["protocol"], method="GET", path=path,
        timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes,
    )

    auth_status = None
    auth_tested = False
    if acct_ref:
        if not _TEST_ACCOUNT_REF_RE.match(acct_ref):
            raise ExecutionPolicyError("Invalid test_account_ref format", reason_code="invalid_parameter")
        # Look up provisioned test credential strictly via LAB_TEST_TOKEN_<REF> env var; never store value.
        env_token = os.getenv(f"LAB_TEST_TOKEN_{acct_ref}")
        if env_token:
            auth_tested = True
            auth_resp = _bounded_http_request(
                pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
                protocol=endpoint["protocol"], method="GET", path=path,
                timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes,
                extra_headers={"X-Lab-Test-Token": env_token},
            )
            auth_status = auth_resp["status_code"]

    boundary_enforced = unauth["status_code"] in {401, 403}
    return {
        "success": True,
        "exit_status": 0,
        "worker_id": "lab-runner-auth",
        "runner_version": RUNNER_VERSION,
        "diagnostics": {
            "operation": "auth_boundary_check",
            "runner_version": RUNNER_VERSION,
            "target_host": endpoint["host"],
            "pinned_ip": endpoint["pinned_ip"],
            "port": endpoint["port"],
            "path": path,
            "unauth_status_code": unauth["status_code"],
            "unauth_headers": unauth["headers"],
            "auth_tested": auth_tested,
            "auth_status_code": auth_status,
            "test_account_ref": acct_ref or None,
            "boundary_enforced": boundary_enforced,
            "credentials_stored": False,
        },
        "verification_criteria_met": False,
        "reproducible": True,
    }


def run_input_validation_check(*, target: dict, parameters: dict, allowed_networks, timeout_seconds: int, max_output_bytes: int, resolver=None) -> dict:
    endpoint = resolve_and_validate_target(target, allowed_networks=allowed_networks, resolver=resolver)
    if endpoint["protocol"] not in {"http", "https"}:
        raise ExecutionPolicyError("input_validation_check requires http or https protocol", reason_code="protocol_not_permitted")
    base_path = validate_safe_url_path(parameters.get("path"))
    param_name = str(parameters.get("parameter_name") or "").strip()
    if not _PARAM_NAME_RE.match(param_name):
        raise ExecutionPolicyError("Invalid parameter_name", reason_code="invalid_parameter")
    probe_id = str(parameters.get("probe_id") or "benign_marker").strip()
    if probe_id not in PROBE_LIBRARY:
        raise ExecutionPolicyError(f"Unsupported probe_id: {probe_id!r}", reason_code="invalid_parameter")
    probe_val = PROBE_LIBRARY[probe_id]

    baseline = _bounded_http_request(
        pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
        protocol=endpoint["protocol"], method="GET",
        path=f"{base_path}?{urlencode({param_name: 'baseline'})}",
        timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes,
    )
    probed = _bounded_http_request(
        pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
        protocol=endpoint["protocol"], method="GET",
        path=f"{base_path}?{urlencode({param_name: probe_val})}",
        timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes,
    )
    probe_text = probed["body_bytes"].decode("utf-8", errors="replace")
    return {
        "success": True,
        "exit_status": 0,
        "worker_id": "lab-runner-input",
        "runner_version": RUNNER_VERSION,
        "diagnostics": {
            "operation": "input_validation_check",
            "runner_version": RUNNER_VERSION,
            "target_host": endpoint["host"],
            "pinned_ip": endpoint["pinned_ip"],
            "port": endpoint["port"],
            "path": base_path,
            "parameter_name": param_name,
            "probe_id": probe_id,
            "baseline_status": baseline["status_code"],
            "probed_status": probed["status_code"],
            "baseline_body_sha256": baseline["body_sha256"],
            "probed_body_sha256": probed["body_sha256"],
            "length_delta": probed["body_size"] - baseline["body_size"],
            "marker_reflected_raw": probe_val in probe_text,
            "note": "Non-destructive response difference recorded; not automatically confirmed as a vulnerability.",
        },
        "verification_criteria_met": False,
        "reproducible": True,
    }


def run_controlled_file_access_check(*, target: dict, parameters: dict, allowed_networks, timeout_seconds: int, max_output_bytes: int, resolver=None) -> dict:
    endpoint = resolve_and_validate_target(target, allowed_networks=allowed_networks, resolver=resolver)
    if endpoint["protocol"] not in {"http", "https"}:
        raise ExecutionPolicyError("controlled_file_access_check requires http or https protocol", reason_code="protocol_not_permitted")
    base_path = validate_safe_url_path(parameters.get("path")).rstrip("/")
    canary = str(parameters.get("canary_file_ref") or "").strip()
    if not _CANARY_NAME_RE.match(canary) or ".." in canary:
        raise ExecutionPolicyError("Invalid canary_file_ref (must be simple filename)", reason_code="invalid_parameter")

    full_path = f"{base_path}/{quote(canary)}" if base_path else f"/{quote(canary)}"
    resp = _bounded_http_request(
        pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
        protocol=endpoint["protocol"], method="GET", path=full_path,
        timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes,
    )
    return {
        "success": True,
        "exit_status": 0,
        "worker_id": "lab-runner-file-check",
        "runner_version": RUNNER_VERSION,
        "diagnostics": {
            "operation": "controlled_file_access_check",
            "runner_version": RUNNER_VERSION,
            "target_host": endpoint["host"],
            "pinned_ip": endpoint["pinned_ip"],
            "port": endpoint["port"],
            "path": full_path,
            "canary_file_ref": canary,
            "status_code": resp["status_code"],
            "body_size": resp["body_size"],
            "body_sha256": resp["body_sha256"],
            "redirect": resp["redirect"],
        },
        "verification_criteria_met": False,
        "reproducible": True,
    }


def run_response_comparison_check(*, target: dict, parameters: dict, allowed_networks, timeout_seconds: int, max_output_bytes: int, resolver=None) -> dict:
    endpoint = resolve_and_validate_target(target, allowed_networks=allowed_networks, resolver=resolver)
    if endpoint["protocol"] not in {"http", "https"}:
        raise ExecutionPolicyError("response_comparison_check requires http or https protocol", reason_code="protocol_not_permitted")
    baseline_path = validate_safe_url_path(parameters.get("baseline_path"))
    test_path = validate_safe_url_path(parameters.get("test_path"))

    base_r = _bounded_http_request(
        pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
        protocol=endpoint["protocol"], method="GET", path=baseline_path,
        timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes,
    )
    test_r = _bounded_http_request(
        pinned_ip=endpoint["pinned_ip"], host_header=endpoint["host"], port=endpoint["port"],
        protocol=endpoint["protocol"], method="GET", path=test_path,
        timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes,
    )
    return {
        "success": True,
        "exit_status": 0,
        "worker_id": "lab-runner-compare",
        "runner_version": RUNNER_VERSION,
        "diagnostics": {
            "operation": "response_comparison_check",
            "runner_version": RUNNER_VERSION,
            "target_host": endpoint["host"],
            "pinned_ip": endpoint["pinned_ip"],
            "port": endpoint["port"],
            "baseline_path": baseline_path,
            "test_path": test_path,
            "baseline_status": base_r["status_code"],
            "test_status": test_r["status_code"],
            "status_changed": base_r["status_code"] != test_r["status_code"],
            "body_sha256_match": base_r["body_sha256"] == test_r["body_sha256"],
            "length_delta": test_r["body_size"] - base_r["body_size"],
            "baseline_body_sha256": base_r["body_sha256"],
            "test_body_sha256": test_r["body_sha256"],
            "note": "Differences recorded deterministically; not automatically interpreted as a vulnerability.",
        },
        "verification_criteria_met": False,
        "reproducible": True,
    }


ACTIVE_RUNNERS = {
    "http_header_check": run_http_header_check,
    "tls_config_check": run_tls_config_check,
    "service_version_check": run_service_version_check,
    "auth_boundary_check": run_auth_boundary_check,
    "input_validation_check": run_input_validation_check,
    "controlled_file_access_check": run_controlled_file_access_check,
    "response_comparison_check": run_response_comparison_check,
}
