"""Restricted host-side adapter for the isolated `ctf-worker` container.

Security boundary:
- Imported ONLY by the trusted host-side worker controller, never by FastAPI.
- Uses a fixed container identity (`ctf-worker`) and fixed command arguments.
- Invokes the Docker CLI with `shell=False`, `stdin=subprocess.DEVNULL`, strict
  timeouts, and a minimal environment that excludes application secrets.
- Returns bounded, schema-validated structured diagnostics with no host paths,
  environment variables, credentials, or challenge file contents.
"""

import json
import os
import re
import shutil
import subprocess
import time

# Fixed container identity; never accepted from API payloads or task fields.
CONTAINER_NAME = "ctf-worker"

HEALTH_CHECK_TIMEOUT_SECONDS = 5
ENV_TEST_TIMEOUT_SECONDS = 15
ANALYSIS_TIMEOUT_SECONDS = 20
MAX_OUTPUT_BYTES = 4096
MAX_ANALYSIS_OUTPUT_BYTES = 65536
MAX_RESULT_CHARS = 8000
MAX_ERROR_CHARS = 4000
MAX_STRINGS_COUNT = 500
MIN_STRING_LENGTH_DEFAULT = 6

_CHALLENGE_UID_RE = re.compile(r"^chal-[0-9a-f]{12}$")

_ALLOWED_ENV_KEYS = (
    "PATH",
    "HOME",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "DOCKER_CONTEXT",
    "XDG_RUNTIME_DIR",
    "SYSTEMROOT",
)

EXPECTED_TOOLS = (
    "file",
    "strings",
    "objdump",
    "xxd",
    "jq",
    "openssl",
    "gdb",
    "exiftool",
    "foremost",
    "pngcheck",
)

EXPECTED_PYTHON_PACKAGES = (
    "Crypto",
    "cryptography",
    "bs4",
    "PIL",
    "pefile",
    "capstone",
    "z3",
    "elftools",
)

# Fixed, harmless diagnostic script executed via `python3 -I` (isolated mode)
# so files inside /workspace cannot shadow stdlib modules or inject code.
_FIXED_ENV_TEST_SCRIPT = (
    "import importlib.util, json, os, shutil, sys; "
    f"tools = {EXPECTED_TOOLS!r}; "
    f"pkgs = {EXPECTED_PYTHON_PACKAGES!r}; "
    "print(json.dumps({"
    "'python_version': sys.version.split()[0], "
    "'effective_uid': os.geteuid(), "
    "'non_root': os.geteuid() != 0, "
    "'workspace_accessible': os.path.isdir('/workspace'), "
    "'challenges_accessible': os.path.isdir('/challenges'), "
    "'tools': {t: shutil.which(t) is not None for t in tools}, "
    "'python_packages': {p: importlib.util.find_spec(p) is not None for p in pkgs}"
    "}))"
)


def _minimal_docker_env() -> dict[str, str]:
    """Build a minimal subprocess env without WORKER_API_TOKEN or app secrets."""
    return {
        key: os.environ[key]
        for key in _ALLOWED_ENV_KEYS
        if key in os.environ
    }


def _duration_ms(start: float) -> int:
    return max(0, int((time.monotonic() - start) * 1000))


def _make_result(
    operation: str,
    success: bool,
    duration_ms: int,
    diagnostics: dict | None = None,
    error_category: str | None = None,
) -> dict:
    return {
        "operation": operation,
        "success": success,
        "container": CONTAINER_NAME,
        "duration_ms": duration_ms,
        "diagnostics": diagnostics if diagnostics is not None else {},
        "error_category": error_category,
    }


def _run_docker_fixed(
    args: list[str],
    timeout: int,
) -> tuple[subprocess.CompletedProcess | None, str | None, str]:
    """Run the Docker CLI with an explicit argument list and no shell."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return None, "docker_unavailable", "Docker CLI is not available on PATH"

    command = [docker_bin, *args]
    try:
        completed = subprocess.run(
            command,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=_minimal_docker_env(),
        )
    except FileNotFoundError:
        return None, "docker_unavailable", "Docker CLI executable could not be run"
    except subprocess.TimeoutExpired:
        return None, "timeout", f"Docker command timed out after {timeout}s"
    except OSError:
        return None, "docker_command_failed", "Docker CLI invocation failed"

    return completed, None, ""


def _sanitize_stderr_hint(stderr: str | None, returncode: int) -> str:
    """Return a short, non-sensitive error hint without raw stderr dumps."""
    lowered = (stderr or "").lower()
    if "no such object" in lowered or "no such container" in lowered:
        return "Target container does not exist"
    if "permission denied" in lowered:
        return "Permission denied communicating with Docker daemon"
    if "cannot connect to the docker daemon" in lowered or "is the docker daemon running" in lowered:
        return "Docker daemon is unreachable"
    return f"Docker CLI exited with status {returncode}"


def _validate_state_payload(raw_stdout: str) -> tuple[dict | None, str | None]:
    if len(raw_stdout.encode("utf-8", errors="replace")) > MAX_OUTPUT_BYTES:
        return None, "output_too_large"

    try:
        parsed = json.loads(raw_stdout)
    except (TypeError, json.JSONDecodeError):
        return None, "unexpected_output"

    if not isinstance(parsed, dict):
        return None, "unexpected_output"

    status = parsed.get("Status")
    running = parsed.get("Running")
    if not isinstance(status, str) or not isinstance(running, bool):
        return None, "unexpected_output"

    diagnostics: dict = {
        "status": status[:32],
        "running": running,
    }

    if isinstance(parsed.get("OOMKilled"), bool):
        diagnostics["oom_killed"] = parsed["OOMKilled"]

    exit_code = parsed.get("ExitCode")
    if isinstance(exit_code, int) and not isinstance(exit_code, bool):
        diagnostics["exit_code"] = exit_code

    health = parsed.get("Health")
    if isinstance(health, dict) and isinstance(health.get("Status"), str):
        diagnostics["health"] = health["Status"][:32]

    return diagnostics, None


def _validate_env_test_payload(raw_stdout: str) -> tuple[dict | None, str | None]:
    if len(raw_stdout.encode("utf-8", errors="replace")) > MAX_OUTPUT_BYTES:
        return None, "output_too_large"

    try:
        parsed = json.loads(raw_stdout)
    except (TypeError, json.JSONDecodeError):
        return None, "unexpected_output"

    if not isinstance(parsed, dict):
        return None, "unexpected_output"

    python_version = parsed.get("python_version")
    effective_uid = parsed.get("effective_uid")
    non_root = parsed.get("non_root")
    workspace_accessible = parsed.get("workspace_accessible")
    challenges_accessible = parsed.get("challenges_accessible")
    tools = parsed.get("tools")
    python_packages = parsed.get("python_packages")

    if (
        not isinstance(python_version, str)
        or not python_version
        or not isinstance(effective_uid, int)
        or isinstance(effective_uid, bool)
        or not isinstance(non_root, bool)
        or not isinstance(workspace_accessible, bool)
        or not isinstance(challenges_accessible, bool)
        or not isinstance(tools, dict)
        or not isinstance(python_packages, dict)
    ):
        return None, "unexpected_output"

    validated_tools: dict[str, bool] = {}
    for tool_name in EXPECTED_TOOLS:
        value = tools.get(tool_name)
        if not isinstance(value, bool):
            return None, "unexpected_output"
        validated_tools[tool_name] = value

    validated_packages: dict[str, bool] = {}
    for pkg_name in EXPECTED_PYTHON_PACKAGES:
        value = python_packages.get(pkg_name)
        if not isinstance(value, bool):
            return None, "unexpected_output"
        validated_packages[pkg_name] = value

    return {
        "python_version": python_version[:32],
        "effective_uid": effective_uid,
        "non_root": non_root,
        "workspace_accessible": workspace_accessible,
        "challenges_accessible": challenges_accessible,
        "tools": validated_tools,
        "python_packages": validated_packages,
    }, None


def check_worker_health() -> dict:
    """Inspect whether the fixed `ctf-worker` container is running."""
    start = time.monotonic()
    completed, error_category, message = _run_docker_fixed(
        ["inspect", "--format", "{{json .State}}", CONTAINER_NAME],
        timeout=HEALTH_CHECK_TIMEOUT_SECONDS,
    )

    if error_category is not None or completed is None:
        return _make_result(
            operation="worker_health_check",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": message},
            error_category=error_category,
        )

    if completed.returncode != 0:
        hint = _sanitize_stderr_hint(completed.stderr, completed.returncode)
        lowered = (completed.stderr or "").lower()
        category = (
            "container_not_found"
            if ("no such object" in lowered or "no such container" in lowered)
            else "docker_command_failed"
        )
        return _make_result(
            operation="worker_health_check",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": hint, "returncode": completed.returncode},
            error_category=category,
        )

    diagnostics, validation_error = _validate_state_payload(completed.stdout)
    if validation_error is not None or diagnostics is None:
        return _make_result(
            operation="worker_health_check",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": "Container state output failed validation"},
            error_category=validation_error or "unexpected_output",
        )

    if not diagnostics["running"]:
        return _make_result(
            operation="worker_health_check",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics=diagnostics,
            error_category="container_not_running",
        )

    return _make_result(
        operation="worker_health_check",
        success=True,
        duration_ms=_duration_ms(start),
        diagnostics=diagnostics,
        error_category=None,
    )


def run_worker_environment_test() -> dict:
    """Run the fixed, harmless isolated Python diagnostic inside `ctf-worker`."""
    start = time.monotonic()

    health = check_worker_health()
    if not health["success"]:
        return _make_result(
            operation="worker_environment_test",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics=health["diagnostics"],
            error_category=health["error_category"],
        )

    completed, error_category, message = _run_docker_fixed(
        ["exec", CONTAINER_NAME, "python3", "-I", "-c", _FIXED_ENV_TEST_SCRIPT],
        timeout=ENV_TEST_TIMEOUT_SECONDS,
    )

    if error_category is not None or completed is None:
        return _make_result(
            operation="worker_environment_test",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": message},
            error_category=error_category,
        )

    if completed.returncode != 0:
        hint = _sanitize_stderr_hint(completed.stderr, completed.returncode)
        return _make_result(
            operation="worker_environment_test",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": hint, "returncode": completed.returncode},
            error_category="docker_command_failed",
        )

    diagnostics, validation_error = _validate_env_test_payload(completed.stdout)
    if validation_error is not None or diagnostics is None:
        return _make_result(
            operation="worker_environment_test",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": "Environment test output failed validation"},
            error_category=validation_error or "unexpected_output",
        )

    if not diagnostics["non_root"]:
        return _make_result(
            operation="worker_environment_test",
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics=diagnostics,
            error_category="security_check_failed",
        )

    return _make_result(
        operation="worker_environment_test",
        success=True,
        duration_ms=_duration_ms(start),
        diagnostics=diagnostics,
        error_category=None,
    )


def format_bounded_result(result: dict, max_chars: int = MAX_RESULT_CHARS) -> str:
    """Serialize a structured result dict to JSON within a strict length cap."""
    serialized = json.dumps(result, separators=(",", ":"), sort_keys=True)
    if len(serialized) <= max_chars:
        return serialized

    fallback = {
        "operation": str(result.get("operation", "unknown"))[:64],
        "success": False,
        "container": CONTAINER_NAME,
        "duration_ms": int(result.get("duration_ms", 0))
        if isinstance(result.get("duration_ms"), int)
        else 0,
        "diagnostics": {"message": "Serialized result exceeded maximum allowed size", "truncated": True},
        "error_category": "output_too_large",
    }
    return json.dumps(fallback, separators=(",", ":"), sort_keys=True)[:max_chars]


# ---------------------------------------------------------------------------
# Static Analysis Engine v1 (fixed container scripts, zero arbitrary args)
# ---------------------------------------------------------------------------

_CONTAINER_PATH_GUARD = """\
import hashlib, json, os, shutil, stat, subprocess, sys
root = os.path.realpath(sys.argv[1])
raw_target = sys.argv[2]
target = os.path.realpath(raw_target)
if os.path.islink(raw_target) or not target.startswith(root + os.sep) or not os.path.isfile(target):
    print(json.dumps({"_error": "invalid_target_path"}))
    sys.exit(2)
"""

_BASIC_INSPECTION_SCRIPT = _CONTAINER_PATH_GUARD + """\
st = os.stat(target)
h = hashlib.sha256()
magic = b""
with open(target, "rb") as f:
    chunk = f.read(65536)
    magic = chunk[:16]
    while chunk:
        h.update(chunk)
        chunk = f.read(65536)
file_bin = shutil.which("file")
desc = None
mime = None
file_avail = file_bin is not None
if file_avail:
    r1 = subprocess.run([file_bin, "-b", "--", target], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, check=False)
    desc = r1.stdout.strip()[:256] if r1.returncode == 0 else None
    r2 = subprocess.run([file_bin, "-b", "--mime-type", "--", target], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, check=False)
    mime = r2.stdout.strip()[:128] if r2.returncode == 0 else None
print(json.dumps({
    "file_size": st.st_size,
    "sha256": h.hexdigest(),
    "magic_hex": magic.hex(),
    "mode_octal": oct(stat.S_IMODE(st.st_mode)),
    "file_tool_available": file_avail,
    "file_description": desc,
    "mime_type": mime,
}))
"""

_STRING_EXTRACTION_SCRIPT = _CONTAINER_PATH_GUARD + """\
min_len = int(sys.argv[3])
max_count = int(sys.argv[4])
strings_bin = shutil.which("strings")
if not strings_bin:
    print(json.dumps({"_error": "tool_unavailable", "tool": "strings"}))
    sys.exit(3)
proc = subprocess.run([strings_bin, "-n", str(min_len), "--", target], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, check=False)
if proc.returncode != 0:
    print(json.dumps({"_error": "tool_failed", "tool": "strings", "returncode": proc.returncode}))
    sys.exit(4)
all_lines = [line[:256] for line in proc.stdout.splitlines()]
selected = []
used_bytes = 0
max_bytes = 48000
for line in all_lines[:max_count]:
    sz = len(line.encode("utf-8", errors="replace")) + 4
    if used_bytes + sz > max_bytes:
        break
    selected.append(line)
    used_bytes += sz
truncated = len(selected) < len(all_lines)
print(json.dumps({
    "tool": "strings",
    "min_length": min_len,
    "total_found": len(all_lines),
    "returned_count": len(selected),
    "truncated": truncated,
    "strings": selected,
}))
"""

_IMAGE_ANALYSIS_SCRIPT = _CONTAINER_PATH_GUARD + """\
with open(target, "rb") as f:
    magic = f.read(16)
out = {
    "pil_available": False,
    "exiftool_available": False,
    "pngcheck_available": False,
    "is_image": False,
    "format": None,
    "mode": None,
    "width": None,
    "height": None,
    "exif": {},
    "exiftool": {},
    "pngcheck_ok": None,
}
try:
    from PIL import Image
    out["pil_available"] = True
    try:
        with Image.open(target) as img:
            out["is_image"] = True
            out["format"] = str(img.format)[:32] if img.format else None
            out["mode"] = str(img.mode)[:32] if img.mode else None
            out["width"] = int(img.width)
            out["height"] = int(img.height)
            exif = img.getexif()
            if exif:
                for k, v in list(exif.items())[:30]:
                    if isinstance(v, (int, float, bool, str)):
                        out["exif"][str(k)] = str(v)[:128]
    except Exception:
        out["is_image"] = False
except ImportError:
    pass
et_bin = shutil.which("exiftool")
if et_bin:
    out["exiftool_available"] = True
    r = subprocess.run([et_bin, "-j", "-n", "--", target], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, check=False)
    if r.returncode == 0 and r.stdout.strip():
        try:
            parsed = json.loads(r.stdout)
            skip = {"SourceFile", "Directory", "FileName"}
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                for k, v in list(parsed[0].items())[:40]:
                    if k not in skip and isinstance(v, (int, float, bool, str)):
                        out["exiftool"][str(k)[:64]] = str(v)[:128]
        except Exception:
            pass
pc_bin = shutil.which("pngcheck")
if pc_bin and magic.startswith(b"\\x89PNG\\r\\n\\x1a\\n"):
    out["pngcheck_available"] = True
    r = subprocess.run([pc_bin, "-q", "--", target], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, check=False)
    out["pngcheck_ok"] = r.returncode == 0
print(json.dumps(out))
"""

_BINARY_ANALYSIS_SCRIPT = _CONTAINER_PATH_GUARD + """\
with open(target, "rb") as f:
    magic = f.read(16)
out = {
    "format": "unknown",
    "architecture": None,
    "bits": None,
    "endianness": None,
    "entry_point": None,
    "file_description": None,
    "sections": [],
    "imports": [],
    "strings_sample": [],
    "tools": {},
}
file_bin = shutil.which("file")
out["tools"]["file"] = file_bin is not None
if file_bin:
    r = subprocess.run([file_bin, "-b", "--", target], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, check=False)
    out["file_description"] = r.stdout.strip()[:256] if r.returncode == 0 else None
if magic.startswith(b"\\x7fELF"):
    out["format"] = "elf"
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.dynamic import DynamicSection
        out["tools"]["elftools"] = True
        with open(target, "rb") as f:
            elf = ELFFile(f)
            out["architecture"] = str(elf.get_machine_arch())[:64]
            out["bits"] = int(elf.elfclass)
            out["endianness"] = "little" if elf.little_endian else "big"
            out["entry_point"] = hex(elf.header["e_entry"])
            for sec in list(elf.iter_sections())[:64]:
                out["sections"].append({"name": str(sec.name)[:64], "size": int(sec["sh_size"]), "type": str(sec["sh_type"])[:32]})
                if isinstance(sec, DynamicSection):
                    for tag in sec.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED" and len(out["imports"]) < 64:
                            out["imports"].append(str(tag.needed)[:128])
    except Exception:
        out["tools"]["elftools"] = False
elif magic.startswith(b"MZ"):
    out["format"] = "pe"
    try:
        import pefile
        out["tools"]["pefile"] = True
        pe = pefile.PE(target, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        out["architecture"] = str(pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)))[:64]
        out["bits"] = 64 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32
        out["endianness"] = "little"
        out["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        for sec in list(pe.sections)[:64]:
            out["sections"].append({"name": sec.Name.decode("utf-8", errors="replace").rstrip("\\x00")[:64], "size": int(sec.Misc_VirtualSize), "type": "pe_section"})
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in list(pe.DIRECTORY_ENTRY_IMPORT)[:64]:
                out["imports"].append(entry.dll.decode("utf-8", errors="replace")[:128])
        pe.close()
    except Exception:
        out["tools"]["pefile"] = False
strings_bin = shutil.which("strings")
out["tools"]["strings"] = strings_bin is not None
if strings_bin:
    r = subprocess.run([strings_bin, "-n", "6", "--", target], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, check=False)
    if r.returncode == 0:
        out["strings_sample"] = [line[:128] for line in r.stdout.splitlines()[:100]]
print(json.dumps(out))
"""

_ARCHIVE_INSPECTION_SCRIPT = _CONTAINER_PATH_GUARD + """\
import tarfile, zipfile
MAX_ENTRIES = 100
MAX_UNCOMP = 100 * 1024 * 1024
MAX_RATIO = 20.0
MAX_LIST = 200
ARCH_EXTS = {".zip", ".tar", ".tgz", ".tbz2", ".txz", ".gz", ".bz2", ".xz", ".7z", ".rar"}
SUSP_EXTS = {".sh", ".exe", ".elf", ".py", ".bat", ".ps1", ".dll", ".so"}
out = {
    "archive_type": "unsupported",
    "entry_count": 0,
    "total_compressed": 0,
    "total_uncompressed": 0,
    "entries": [],
    "entries_truncated": False,
    "suspicious_entries": [],
    "nested_archives": [],
    "exceeds_entry_limit": False,
    "exceeds_size_limit": False,
    "exceeds_ratio_limit": False,
}
def flag_name(name, is_link=False):
    reasons = []
    if is_link:
        reasons.append("symlink")
    if name.startswith("/") or "\\\\" in name or (len(name) >= 2 and name[1] == ":"):
        reasons.append("unsafe_path")
    if ".." in name.replace("\\\\", "/").split("/"):
        reasons.append("path_traversal")
    ext = os.path.splitext(name.lower())[1]
    if ext in SUSP_EXTS:
        reasons.append("executable_extension")
    return reasons, (ext in ARCH_EXTS or name.lower().endswith((".tar.gz", ".tar.bz2", ".tar.xz")))
if zipfile.is_zipfile(target):
    out["archive_type"] = "zip"
    with zipfile.ZipFile(target, "r") as zf:
        infos = zf.infolist()
        out["entry_count"] = len(infos)
        out["exceeds_entry_limit"] = len(infos) > MAX_ENTRIES
        out["entries_truncated"] = len(infos) > MAX_LIST
        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            is_link = stat.S_ISLNK(mode)
            out["total_compressed"] += max(0, info.compress_size)
            out["total_uncompressed"] += max(0, info.file_size)
            ratio = (info.file_size / info.compress_size) if info.compress_size > 0 else (999.0 if info.file_size > 0 else 0.0)
            if info.file_size >= 1024 and ratio > MAX_RATIO:
                out["exceeds_ratio_limit"] = True
            reasons, is_nested = flag_name(info.filename, is_link)
            if info.flag_bits & 1:
                reasons.append("encrypted")
            if reasons and len(out["suspicious_entries"]) < 50:
                out["suspicious_entries"].append({"name": info.filename[:160], "reasons": reasons})
            if is_nested and len(out["nested_archives"]) < 50:
                out["nested_archives"].append(info.filename[:160])
            if len(out["entries"]) < MAX_LIST:
                out["entries"].append({"name": info.filename[:160], "size": info.file_size, "compressed_size": info.compress_size, "ratio": round(ratio, 2), "is_dir": info.is_dir(), "is_symlink": is_link})
        out["exceeds_size_limit"] = out["total_uncompressed"] > MAX_UNCOMP
elif tarfile.is_tarfile(target):
    out["archive_type"] = "tar"
    with tarfile.open(target, "r:*") as tf:
        members = tf.getmembers()
        out["entry_count"] = len(members)
        out["exceeds_entry_limit"] = len(members) > MAX_ENTRIES
        out["entries_truncated"] = len(members) > MAX_LIST
        for m in members:
            is_link = m.issym() or m.islnk()
            out["total_uncompressed"] += max(0, m.size)
            reasons, is_nested = flag_name(m.name, is_link)
            if reasons and len(out["suspicious_entries"]) < 50:
                out["suspicious_entries"].append({"name": m.name[:160], "reasons": reasons})
            if is_nested and len(out["nested_archives"]) < 50:
                out["nested_archives"].append(m.name[:160])
            if len(out["entries"]) < MAX_LIST:
                out["entries"].append({"name": m.name[:160], "size": m.size, "compressed_size": None, "ratio": None, "is_dir": m.isdir(), "is_symlink": is_link})
        out["exceeds_size_limit"] = out["total_uncompressed"] > MAX_UNCOMP
print(json.dumps(out))
"""


def _validate_challenge_container_path(
    challenge_uid: str,
    relative_path: str,
) -> tuple[str, str]:
    """Validate challenge UID and relative file path, returning container paths."""
    if not isinstance(challenge_uid, str) or not _CHALLENGE_UID_RE.match(challenge_uid):
        raise ValueError("Invalid challenge UID")

    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        raise ValueError("Invalid relative file path")
    if "\\" in relative_path or relative_path.startswith("/"):
        raise ValueError("Relative path must not be absolute or contain backslashes")
    if len(relative_path) >= 2 and relative_path[1] == ":" and relative_path[0].isalpha():
        raise ValueError("Windows drive paths are not allowed")

    parts = relative_path.split("/")
    for part in parts:
        if not part or part in {".", ".."}:
            raise ValueError("Path traversal or empty segment is not allowed")
        if part.endswith((" ", ".")):
            raise ValueError("Unsafe trailing character in path segment")

    norm_rel = "/".join(parts)
    root = f"/workspace/challenges/{challenge_uid}/files"
    target = f"{root}/{norm_rel}"
    return root, target


def _run_analysis_script(
    *,
    operation: str,
    challenge_uid: str,
    relative_path: str,
    script: str,
    extra_args: list[str] | None = None,
    timeout: int = ANALYSIS_TIMEOUT_SECONDS,
) -> dict:
    start = time.monotonic()
    try:
        container_root, container_target = _validate_challenge_container_path(
            challenge_uid, relative_path
        )
    except ValueError as exc:
        return _make_result(
            operation=operation,
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": str(exc)},
            error_category="invalid_path",
        )

    health = check_worker_health()
    if not health["success"]:
        return _make_result(
            operation=operation,
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics=health["diagnostics"],
            error_category=health["error_category"],
        )

    argv = [
        "exec",
        CONTAINER_NAME,
        "python3",
        "-I",
        "-c",
        script,
        container_root,
        container_target,
    ]
    if extra_args:
        argv.extend(extra_args)

    completed, error_category, message = _run_docker_fixed(argv, timeout=timeout)
    if error_category is not None or completed is None:
        return _make_result(
            operation=operation,
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": message},
            error_category=error_category,
        )

    if len(completed.stdout.encode("utf-8", errors="replace")) > MAX_ANALYSIS_OUTPUT_BYTES:
        return _make_result(
            operation=operation,
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": "Analysis output exceeded maximum allowed size"},
            error_category="output_too_large",
        )

    try:
        parsed = json.loads(completed.stdout) if completed.stdout.strip() else None
    except json.JSONDecodeError:
        parsed = None

    if isinstance(parsed, dict) and "_error" in parsed:
        err_key = str(parsed["_error"])[:64]
        if err_key == "invalid_target_path":
            return _make_result(
                operation=operation,
                success=False,
                duration_ms=_duration_ms(start),
                diagnostics={"message": "Target file does not exist inside challenge workspace"},
                error_category="file_not_found",
            )
        if err_key == "tool_unavailable":
            tool_name = str(parsed.get("tool", "unknown"))[:32]
            return _make_result(
                operation=operation,
                success=False,
                duration_ms=_duration_ms(start),
                diagnostics={"message": f"Required analysis tool is unavailable: {tool_name}", "tool": tool_name},
                error_category="tool_unavailable",
            )
        return _make_result(
            operation=operation,
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": f"Analysis tool failed: {err_key}"},
            error_category="tool_failed",
        )

    if completed.returncode != 0:
        hint = _sanitize_stderr_hint(completed.stderr, completed.returncode)
        return _make_result(
            operation=operation,
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": hint, "returncode": completed.returncode},
            error_category="docker_command_failed",
        )

    if not isinstance(parsed, dict):
        return _make_result(
            operation=operation,
            success=False,
            duration_ms=_duration_ms(start),
            diagnostics={"message": "Analysis output failed validation"},
            error_category="unexpected_output",
        )

    parsed["target_relative_path"] = relative_path
    return _make_result(
        operation=operation,
        success=True,
        duration_ms=_duration_ms(start),
        diagnostics=parsed,
        error_category=None,
    )


def analyze_basic_inspection(challenge_uid: str, relative_path: str) -> dict:
    """Profile A: read-only basic file inspection inside `ctf-worker`."""
    return _run_analysis_script(
        operation="challenge_basic_inspection",
        challenge_uid=challenge_uid,
        relative_path=relative_path,
        script=_BASIC_INSPECTION_SCRIPT,
    )


def analyze_string_extraction(
    challenge_uid: str,
    relative_path: str,
    min_length: int = MIN_STRING_LENGTH_DEFAULT,
) -> dict:
    """Profile B: bounded `strings` extraction inside `ctf-worker`."""
    if not isinstance(min_length, int) or isinstance(min_length, bool) or not (4 <= min_length <= 64):
        return _make_result(
            operation="challenge_string_extraction",
            success=False,
            duration_ms=0,
            diagnostics={"message": "min_length must be an integer between 4 and 64"},
            error_category="invalid_parameter",
        )
    return _run_analysis_script(
        operation="challenge_string_extraction",
        challenge_uid=challenge_uid,
        relative_path=relative_path,
        script=_STRING_EXTRACTION_SCRIPT,
        extra_args=[str(min_length), str(MAX_STRINGS_COUNT)],
    )


def analyze_image_analysis(challenge_uid: str, relative_path: str) -> dict:
    """Profile C: read-only image and EXIF inspection inside `ctf-worker`."""
    return _run_analysis_script(
        operation="challenge_image_analysis",
        challenge_uid=challenge_uid,
        relative_path=relative_path,
        script=_IMAGE_ANALYSIS_SCRIPT,
    )


def analyze_binary_analysis(challenge_uid: str, relative_path: str) -> dict:
    """Profile D: read-only ELF/PE metadata inspection inside `ctf-worker`."""
    return _run_analysis_script(
        operation="challenge_binary_analysis",
        challenge_uid=challenge_uid,
        relative_path=relative_path,
        script=_BINARY_ANALYSIS_SCRIPT,
    )


def analyze_archive_inspection(challenge_uid: str, relative_path: str) -> dict:
    """Profile E: list-only archive inspection inside `ctf-worker`."""
    return _run_analysis_script(
        operation="challenge_archive_inspection",
        challenge_uid=challenge_uid,
        relative_path=relative_path,
        script=_ARCHIVE_INSPECTION_SCRIPT,
    )
