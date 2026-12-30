"""Safe host-side persistence for bounded static analysis artifacts.

Stores artifacts strictly inside `workspace/challenges/<challenge_uid>/analysis/<run_id>/`,
computes SHA-256 digests, enforces size limits, strips executable permissions,
and returns only project-relative paths.
"""

import hashlib
import json
import os
from pathlib import Path
import re

try:
    from .resource_config import enforce_disk_space
except ImportError:
    from resource_config import enforce_disk_space

PROJECT_ROOT = Path(__file__).resolve().parents[1]

MAX_ARTIFACT_BYTES = 65536
_CHALLENGE_UID_RE = re.compile(r"^chal-[0-9a-f]{12}$")
_ARTIFACT_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

ARTIFACT_TYPE_BY_OPERATION = {
    "challenge_basic_inspection": ("basic_report", "basic_inspection.json"),
    "challenge_string_extraction": ("strings", "strings.txt"),
    "challenge_image_analysis": ("image_metadata", "image_analysis.json"),
    "challenge_binary_analysis": ("binary_report", "binary_analysis.json"),
    "challenge_archive_inspection": ("archive_report", "archive_inspection.json"),
}


def validate_challenge_uid(challenge_uid: str) -> str:
    if not isinstance(challenge_uid, str) or not _CHALLENGE_UID_RE.match(challenge_uid):
        raise ValueError("Invalid challenge UID")
    return challenge_uid


def validate_relative_challenge_path(relative_path: str) -> str:
    """Validate a relative path inside a challenge's `files/` directory."""
    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        raise ValueError("Invalid relative file path")
    if "\\" in relative_path or relative_path.startswith("/"):
        raise ValueError("Path must be relative POSIX path")
    if len(relative_path) >= 2 and relative_path[1] == ":" and relative_path[0].isalpha():
        raise ValueError("Windows drive paths are not allowed")

    parts = relative_path.split("/")
    for part in parts:
        if not part or part in {".", ".."}:
            raise ValueError("Path traversal or empty segment is not allowed")
        if part.endswith((" ", ".")):
            raise ValueError("Unsafe trailing character in path segment")

    return "/".join(parts)


def write_analysis_artifact(
    *,
    challenge_uid: str,
    analysis_id: int,
    artifact_type: str,
    filename: str,
    content_bytes: bytes,
    project_root: Path | None = None,
    max_bytes: int = MAX_ARTIFACT_BYTES,
) -> dict:
    """Write a bounded artifact into the challenge's isolated analysis directory."""
    uid = validate_challenge_uid(challenge_uid)
    if not isinstance(analysis_id, int) or isinstance(analysis_id, bool) or analysis_id < 1:
        raise ValueError("Invalid analysis ID")
    if not _ARTIFACT_FILENAME_RE.match(filename) or ".." in filename:
        raise ValueError("Invalid artifact filename")

    if len(content_bytes) > max_bytes:
        content_bytes = content_bytes[:max_bytes]

    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    analysis_root = (root / "workspace" / "challenges" / uid / "analysis").resolve()
    target_dir = (analysis_root / str(analysis_id)).resolve()
    target_path = (target_dir / filename).resolve()

    # Enforce strict workspace boundary.
    target_path.relative_to(analysis_root)

    # Enforce disk-space guard before writing artifact (no auto-cleanup).
    enforce_disk_space(
        analysis_root,
        required_bytes=len(content_bytes),
        action="analysis_artifact_write",
        actor="analysis_store",
    )

    target_dir.mkdir(parents=True, exist_ok=True)
    target_path.write_bytes(content_bytes)
    try:
        os.chmod(target_path, 0o644)
    except OSError:
        pass

    sha256 = hashlib.sha256(content_bytes).hexdigest()
    relative_path = f"workspace/challenges/{uid}/analysis/{analysis_id}/{filename}"
    return {
        "artifact_type": artifact_type[:64],
        "relative_path": relative_path,
        "sha256": sha256,
        "file_size": len(content_bytes),
    }


def save_operation_artifact(
    *,
    operation: str,
    challenge_uid: str,
    analysis_id: int,
    analysis_result: dict,
    project_root: Path | None = None,
) -> dict:
    """Persist the primary bounded artifact for a completed analysis run."""
    spec = ARTIFACT_TYPE_BY_OPERATION.get(operation)
    if spec is None:
        raise ValueError(f"Unsupported analysis operation: {operation}")
    artifact_type, filename = spec

    if operation == "challenge_string_extraction":
        diagnostics = analysis_result.get("diagnostics") or {}
        strings_list = diagnostics.get("strings") or []
        content = "\n".join(str(s) for s in strings_list)
        if content:
            content += "\n"
        content_bytes = content.encode("utf-8", errors="replace")
    else:
        content_bytes = (
            json.dumps(analysis_result, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8", errors="replace")

    return write_analysis_artifact(
        challenge_uid=challenge_uid,
        analysis_id=analysis_id,
        artifact_type=artifact_type,
        filename=filename,
        content_bytes=content_bytes,
        project_root=project_root,
    )
