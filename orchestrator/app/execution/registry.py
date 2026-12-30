"""Explicit allowlisted operation registry for CTF and vulnerability verification."""

from .models import ExecutionValidationError

# Forbidden parameter keys regardless of operation (never accept arbitrary cmds/paths/containers).
FORBIDDEN_PARAMETER_KEYS = {
    "command",
    "cmd",
    "shell",
    "args",
    "container",
    "container_name",
    "image",
    "mount",
    "mounts",
    "host_path",
    "docker_args",
    "env",
    "script",
    "code",
}

OPERATION_REGISTRY: dict[str, dict] = {
    # --- CTF Controlled Operations (7) ---
    "ctf_file_metadata": {
        "domain": "ctf",
        "description": "Read-only file size, magic bytes, SHA-256, and type metadata inspection inside isolated worker.",
        "allowed_params": {"relative_path"},
        "required_params": {"relative_path"},
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "file_metadata",
    },
    "ctf_archive_inspection": {
        "domain": "ctf",
        "description": "List-only bounded archive inspection with compression ratio and suspicious-entry checks.",
        "allowed_params": {"relative_path"},
        "required_params": {"relative_path"},
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "archive_report",
    },
    "ctf_text_config_parse": {
        "domain": "ctf",
        "description": "Safe bounded text/config/string extraction inside isolated worker without code evaluation.",
        "allowed_params": {"relative_path", "min_length"},
        "required_params": {"relative_path"},
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "text_analysis",
    },
    "ctf_binary_metadata": {
        "domain": "ctf",
        "description": "Read-only ELF/PE architecture, section, and import metadata inspection (never executes binary).",
        "allowed_params": {"relative_path"},
        "required_params": {"relative_path"},
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "binary_report",
    },
    "ctf_format_identification": {
        "domain": "ctf",
        "description": "Restricted image/format identification and EXIF metadata check inside isolated worker.",
        "allowed_params": {"relative_path"},
        "required_params": {"relative_path"},
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "format_report",
    },
    "ctf_challenge_analysis": {
        "domain": "ctf",
        "description": "Controlled challenge-specific static analysis profile returning bounded observations and candidate flags.",
        "allowed_params": {"relative_path", "profile", "expected_flag_sha256"},
        "required_params": {"relative_path"},
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "analysis_output",
    },
    "ctf_isolated_program": {
        "domain": "ctf",
        "description": "Bounded execution of an explicitly approved analysis program name inside isolated ctf-worker (never on host).",
        "allowed_params": {"relative_path", "program_id"},
        "required_params": {"relative_path", "program_id"},
        "approval_required": True,
        "intrusive": True,
        "evidence_category": "execution_output",
    },
    # --- Authorized Vulnerability Verification Checks (7) ---
    "http_header_check": {
        "domain": "vulnerability_research",
        "description": "Non-destructive HTTP response status and security header inspection on an authorized lab target.",
        "allowed_params": {"path", "method"},
        "required_params": set(),
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "http_response",
    },
    "tls_config_check": {
        "domain": "vulnerability_research",
        "description": "Read-only TLS protocol and certificate metadata inspection on an authorized lab port.",
        "allowed_params": {"server_name"},
        "required_params": set(),
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "tls_metadata",
    },
    "service_version_check": {
        "domain": "vulnerability_research",
        "description": "Authorized port service/version identification (no broad port scanning).",
        "allowed_params": {"path"},
        "required_params": set(),
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "service_fingerprint",
    },
    "auth_boundary_check": {
        "domain": "vulnerability_research",
        "description": "Observe authentication boundary using explicitly provided test account reference.",
        "allowed_params": {"path", "test_account_ref"},
        "required_params": {"path"},
        "approval_required": True,
        "intrusive": True,
        "evidence_category": "auth_observation",
    },
    "input_validation_check": {
        "domain": "vulnerability_research",
        "description": "Safe non-destructive input-validation probe using fixed harmless test token.",
        "allowed_params": {"path", "parameter_name", "probe_id"},
        "required_params": {"path", "parameter_name"},
        "approval_required": True,
        "intrusive": True,
        "evidence_category": "input_observation",
    },
    "controlled_file_access_check": {
        "domain": "vulnerability_research",
        "description": "Verify access controls using a specifically provisioned harmless canary file reference.",
        "allowed_params": {"path", "canary_file_ref"},
        "required_params": {"path", "canary_file_ref"},
        "approval_required": True,
        "intrusive": True,
        "evidence_category": "file_access_observation",
    },
    "response_comparison_check": {
        "domain": "vulnerability_research",
        "description": "Compare baseline vs controlled request responses and capture bounded evidence.",
        "allowed_params": {"baseline_path", "test_path"},
        "required_params": {"baseline_path", "test_path"},
        "approval_required": False,
        "intrusive": False,
        "evidence_category": "response_diff",
    },
}

# Only explicitly allowlisted read-only helper programs may run under ctf_isolated_program.
APPROVED_CTF_PROGRAMS = {"file_info", "strings_ascii", "hash_sha256"}


def get_operation_spec(domain: str, operation: str) -> dict:
    spec = OPERATION_REGISTRY.get(operation)
    if spec is None:
        raise ExecutionValidationError(f"Unsupported execution operation: {operation!r}")
    if spec["domain"] != domain:
        raise ExecutionValidationError(
            f"Operation {operation!r} belongs to domain {spec['domain']!r}, not {domain!r}"
        )
    return spec


def validate_operation_parameters(spec: dict, parameters: dict) -> dict:
    if not isinstance(parameters, dict):
        raise ExecutionValidationError("parameters must be a JSON object")

    cleaned: dict = {}
    for raw_k, value in parameters.items():
        key = str(raw_k).strip()
        if key.lower() in FORBIDDEN_PARAMETER_KEYS:
            raise ExecutionValidationError(f"Forbidden parameter key: {key!r}")
        if key not in spec["allowed_params"]:
            raise ExecutionValidationError(f"Unsupported parameter key for operation: {key!r}")
        if isinstance(value, str):
            if "\x00" in value or len(value) > 512:
                raise ExecutionValidationError(f"Invalid string value for parameter {key!r}")
            cleaned[key] = value
        elif isinstance(value, (int, float, bool)) or value is None:
            cleaned[key] = value
        else:
            raise ExecutionValidationError(f"Unsupported value type for parameter {key!r}")

    for req_key in spec["required_params"]:
        if req_key not in cleaned or cleaned[req_key] in (None, ""):
            raise ExecutionValidationError(f"Missing required parameter: {req_key!r}")

    if "relative_path" in cleaned:
        rp = str(cleaned["relative_path"])
        if rp.startswith("/") or "\\" in rp or ".." in rp.split("/") or (len(rp) >= 2 and rp[1] == ":" and rp[0].isalpha()):
            raise ExecutionValidationError("Invalid relative_path (traversal or absolute path forbidden)")

    if "program_id" in cleaned and cleaned["program_id"] not in APPROVED_CTF_PROGRAMS:
        raise ExecutionValidationError(f"Program {cleaned['program_id']!r} is not in APPROVED_CTF_PROGRAMS")

    if "method" in cleaned and str(cleaned["method"]).upper() not in {"GET", "HEAD", "OPTIONS"}:
        raise ExecutionValidationError("Only non-destructive HTTP methods (GET, HEAD, OPTIONS) are allowed")

    if "canary_file_ref" in cleaned:
        cf = str(cleaned["canary_file_ref"])
        if ".." in cf.split("/") or cf.startswith("/") or "\\" in cf:
            raise ExecutionValidationError("Invalid canary_file_ref")

    return cleaned
