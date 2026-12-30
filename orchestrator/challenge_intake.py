"""Secure CTF challenge intake, archive validation, and workspace management.

Security guarantees:
- Treats every uploaded challenge and archive member as untrusted data.
- Never executes uploaded files, extracted scripts, binaries, or Python code.
- Never uses `shell=True` or external extraction commands.
- Enforces strict ZIP path, symlink, duplicate, count, size, ratio, nesting,
  encryption, and nested-archive checks before writing any extracted file.
- Isolates each challenge under its own generated `challenge_uid` directory.
- Exposes only project-relative paths in stored metadata and API responses.
"""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import zipfile

try:
    from .app.database import format_utc, get_connection, initialize_database, utc_now
    from .resource_config import DiskSpaceError, enforce_disk_space
except ImportError:
    from app.database import format_utc, get_connection, initialize_database, utc_now
    from resource_config import DiskSpaceError, enforce_disk_space

PROJECT_ROOT = Path(__file__).resolve().parents[1]

ALLOWED_CATEGORIES = {"crypto", "forensics", "web", "reverse", "general"}

NON_EXTRACTED_ARCHIVE_TYPES = {"gzip", "bzip2", "xz", "7z", "rar", "tar"}
ARCHIVE_EXTENSIONS = {
    ".zip",
    ".tar",
    ".tgz",
    ".tbz2",
    ".txz",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
}

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_READ_CHUNK_SIZE = 65536


@dataclass(frozen=True)
class IntakeLimits:
    max_upload_bytes: int = 50 * 1024 * 1024
    max_zip_entries: int = 100
    max_uncompressed_bytes: int = 100 * 1024 * 1024
    max_single_member_bytes: int = 50 * 1024 * 1024
    max_compression_ratio: float = 20.0
    max_nesting_depth: int = 4
    reject_nested_archives: bool = True


DEFAULT_LIMITS = IntakeLimits()


class ChallengeIntakeError(Exception):
    """Base error for challenge intake validation failures."""


class DuplicateChallengeError(ChallengeIntakeError):
    """Raised when a challenge with the same SHA-256 is already registered."""

    def __init__(self, sha256: str, existing_id: int):
        super().__init__(
            f"Challenge with SHA-256 {sha256} is already registered (id={existing_id})"
        )
        self.sha256 = sha256
        self.existing_id = existing_id


class ArchiveValidationError(ChallengeIntakeError):
    """Raised when a ZIP archive fails security validation."""


def compute_sha256(file_path: Path) -> tuple[str, int]:
    """Compute SHA-256 hex digest and byte length without loading into RAM."""
    digest = hashlib.sha256()
    total = 0
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def detect_file_type_from_bytes(header: bytes) -> str:
    """Identify common file formats strictly from magic bytes (no execution)."""
    if not header:
        return "empty"
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if header.startswith(b"\x7fELF"):
        return "elf"
    if header.startswith(b"MZ"):
        return "pe"
    if header.startswith(b"%PDF-"):
        return "pdf"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if header.startswith((b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a")):
        return "pcap"
    if header.startswith(b"\x1f\x8b"):
        return "gzip"
    if header.startswith(b"BZh"):
        return "bzip2"
    if header.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if header.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if header.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "rar"
    if header.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if len(header) >= 262 and header[257:262] == b"ustar":
        return "tar"
    if b"\x00" not in header:
        try:
            header.decode("utf-8")
            return "text"
        except UnicodeDecodeError:
            pass
    return "binary"


def detect_file_type(file_path: Path) -> str:
    with open(file_path, "rb") as handle:
        header = handle.read(512)
    return detect_file_type_from_bytes(header)


def sanitize_filename(raw_name: str) -> str:
    """Return a safe basename containing only `[A-Za-z0-9._-]`."""
    if not raw_name or "\x00" in raw_name:
        raise ChallengeIntakeError("Invalid filename")

    # Strip any Windows or POSIX directory components.
    basename = raw_name.replace("\\", "/").split("/")[-1].strip()
    if not basename or basename in {".", ".."}:
        raise ChallengeIntakeError("Invalid filename")

    sanitized = _SAFE_FILENAME_RE.sub("_", basename).strip(".")
    if not sanitized or sanitized in {".", ".."}:
        raise ChallengeIntakeError("Filename contains no usable characters")

    return sanitized[:128]


def _ensure_storage_dirs(project_root: Path) -> dict[str, Path]:
    dirs = {
        "inbox": project_root / "challenges" / "inbox",
        "originals": project_root / "challenges" / "originals",
        "processed": project_root / "challenges" / "processed",
        "metadata": project_root / "challenges" / "metadata",
        "workspaces": project_root / "workspace" / "challenges",
    }
    for path in dirs.values():
        path.mkdir(parents=True, exist_ok=True)
    return dirs


def _validate_member_path(raw_name: str, limits: IntakeLimits) -> PurePosixPath:
    """Strictly validate a ZIP member path and return its normalized PurePosixPath."""
    if not raw_name or "\x00" in raw_name:
        raise ArchiveValidationError("Archive entry has an empty or null-byte path")

    if "\\" in raw_name:
        raise ArchiveValidationError(f"Archive entry uses disallowed backslash: {raw_name!r}")

    if raw_name.startswith("/"):
        raise ArchiveValidationError(f"Archive entry uses absolute path: {raw_name!r}")

    if _WINDOWS_DRIVE_RE.match(raw_name):
        raise ArchiveValidationError(f"Archive entry uses Windows drive path: {raw_name!r}")

    pure = PurePosixPath(raw_name)
    if pure.is_absolute():
        raise ArchiveValidationError(f"Archive entry uses absolute path: {raw_name!r}")

    parts = raw_name.split("/")
    # Allow a single trailing slash for directory entries.
    if raw_name.endswith("/"):
        parts = parts[:-1]

    if not parts:
        raise ArchiveValidationError("Archive entry path is empty")

    for part in parts:
        if not part or part in {".", ".."}:
            raise ArchiveValidationError(f"Archive entry contains unsafe path segment: {raw_name!r}")
        if part.endswith((" ", ".")):
            raise ArchiveValidationError(f"Archive entry segment has unsafe trailing char: {raw_name!r}")

    if len(parts) > limits.max_nesting_depth:
        raise ArchiveValidationError(
            f"Archive entry exceeds maximum nesting depth ({limits.max_nesting_depth}): {raw_name!r}"
        )

    return PurePosixPath(*parts)


def _check_compression_ratio(
    member_name: str,
    uncompressed_size: int,
    compressed_size: int,
    limits: IntakeLimits,
) -> None:
    if uncompressed_size < 1024:
        return
    if compressed_size <= 0:
        raise ArchiveValidationError(
            f"Archive entry has suspicious zero compressed size: {member_name!r}"
        )
    ratio = uncompressed_size / compressed_size
    if ratio > limits.max_compression_ratio:
        raise ArchiveValidationError(
            f"Archive entry exceeds max compression ratio ({ratio:.1f} > {limits.max_compression_ratio}): {member_name!r}"
        )


def _is_nested_archive(relative_path: PurePosixPath, detected_type: str) -> bool:
    if detected_type in {"zip"} | NON_EXTRACTED_ARCHIVE_TYPES:
        return True
    name_lower = relative_path.name.lower()
    if name_lower.endswith(".tar.gz") or name_lower.endswith(".tar.bz2") or name_lower.endswith(".tar.xz"):
        return True
    return relative_path.suffix.lower() in ARCHIVE_EXTENSIONS


def _safe_resolve_within(root: Path, relative_path: PurePosixPath) -> Path:
    resolved_root = root.resolve()
    candidate = (resolved_root / Path(*relative_path.parts)).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ArchiveValidationError(
            f"Resolved path escapes challenge workspace: {relative_path.as_posix()!r}"
        ) from exc
    return candidate


def _extract_zip_safely(
    archive_path: Path,
    files_root: Path,
    limits: IntakeLimits,
) -> list[dict]:
    """Validate and safely extract a ZIP archive strictly into `files_root`."""
    if not zipfile.is_zipfile(archive_path):
        raise ArchiveValidationError("File has ZIP signature but is not a valid ZIP archive")

    extracted_records: list[dict] = []
    seen_casefolded: set[str] = set()
    total_declared_uncompressed = 0
    total_actual_uncompressed = 0
    file_count = 0

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if not infos:
                raise ArchiveValidationError("ZIP archive is empty")

            # Phase 1: validate every header before creating any file on disk.
            validated_entries: list[tuple[zipfile.ZipInfo, PurePosixPath, bool]] = []
            for info in infos:
                if info.flag_bits & 0x1:
                    raise ArchiveValidationError(
                        f"Encrypted archive entry is not allowed: {info.filename!r}"
                    )

                mode = (info.external_attr >> 16) & 0o170000
                if stat.S_ISLNK(mode):
                    raise ArchiveValidationError(
                        f"Symlink archive entry is not allowed: {info.filename!r}"
                    )
                if mode != 0 and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    raise ArchiveValidationError(
                        f"Special file archive entry is not allowed: {info.filename!r}"
                    )

                is_dir = info.is_dir() or (mode != 0 and stat.S_ISDIR(mode))
                rel_path = _validate_member_path(info.filename, limits)
                norm_key = rel_path.as_posix().lower()
                if norm_key in seen_casefolded:
                    raise ArchiveValidationError(
                        f"Duplicate archive entry detected: {info.filename!r}"
                    )
                seen_casefolded.add(norm_key)

                if is_dir:
                    validated_entries.append((info, rel_path, True))
                    continue

                file_count += 1
                if file_count > limits.max_zip_entries:
                    raise ArchiveValidationError(
                        f"ZIP archive exceeds maximum entry count ({limits.max_zip_entries})"
                    )

                if info.file_size < 0 or info.file_size > limits.max_single_member_bytes:
                    raise ArchiveValidationError(
                        f"Archive entry exceeds single-file size limit: {info.filename!r}"
                    )

                total_declared_uncompressed += info.file_size
                if total_declared_uncompressed > limits.max_uncompressed_bytes:
                    raise ArchiveValidationError(
                        f"ZIP archive exceeds maximum uncompressed size ({limits.max_uncompressed_bytes} bytes)"
                    )

                _check_compression_ratio(
                    info.filename,
                    info.file_size,
                    info.compress_size,
                    limits,
                )

                validated_entries.append((info, rel_path, False))

            if file_count == 0:
                raise ArchiveValidationError("ZIP archive contains no regular files")

            # Phase 2: stream members to disk enforcing actual byte limits.
            files_root.mkdir(parents=True, exist_ok=True)
            for info, rel_path, is_dir in validated_entries:
                dest_path = _safe_resolve_within(files_root, rel_path)
                if is_dir:
                    dest_path.mkdir(parents=True, exist_ok=True)
                    continue

                dest_path.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                member_bytes = 0
                header_buf = bytearray()

                with zf.open(info, "r") as src, open(dest_path, "wb") as dst:
                    while True:
                        chunk = src.read(_READ_CHUNK_SIZE)
                        if not chunk:
                            break
                        member_bytes += len(chunk)
                        total_actual_uncompressed += len(chunk)
                        if member_bytes > limits.max_single_member_bytes:
                            raise ArchiveValidationError(
                                f"Archive entry exceeded actual single-file size limit: {info.filename!r}"
                            )
                        if total_actual_uncompressed > limits.max_uncompressed_bytes:
                            raise ArchiveValidationError(
                                "ZIP archive exceeded actual total uncompressed size limit"
                            )
                        if len(header_buf) < 512:
                            header_buf.extend(chunk[: 512 - len(header_buf)])
                        digest.update(chunk)
                        dst.write(chunk)

                # Enforce compression ratio against actual extracted size as well.
                _check_compression_ratio(
                    info.filename,
                    member_bytes,
                    info.compress_size,
                    limits,
                )

                # Never preserve executable bits from uploaded archives.
                try:
                    os.chmod(dest_path, 0o644)
                except OSError:
                    pass

                detected = detect_file_type_from_bytes(bytes(header_buf))
                if limits.reject_nested_archives and _is_nested_archive(rel_path, detected):
                    raise ArchiveValidationError(
                        f"Nested archive entry is not allowed: {rel_path.as_posix()!r}"
                    )

                extracted_records.append(
                    {
                        "relative_path": rel_path.as_posix(),
                        "sha256": digest.hexdigest(),
                        "file_size": member_bytes,
                        "detected_type": detected,
                    }
                )
    except zipfile.BadZipFile as exc:
        raise ArchiveValidationError("ZIP archive is corrupted or invalid") from exc

    return extracted_records


def _write_json_file(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def register_challenge(
    source_path: str | Path,
    *,
    name: str | None = None,
    category: str | None = None,
    project_root: Path | None = None,
    db_path: Path | None = None,
    limits: IntakeLimits = DEFAULT_LIMITS,
) -> dict:
    """Safely register a local challenge file and create its isolated workspace.

    Never executes the input file or any extracted member.
    """
    src = Path(source_path)
    if not src.exists() or not src.is_file() or src.is_symlink():
        raise ChallengeIntakeError("Source file does not exist or is not a regular file")

    if category is not None:
        category = category.strip().lower()
        if category not in ALLOWED_CATEGORIES:
            raise ChallengeIntakeError(f"Unsupported category: {category!r}")

    safe_filename = sanitize_filename(src.name)
    display_name = (name or safe_filename).strip()
    if not display_name:
        raise ChallengeIntakeError("Challenge name cannot be blank")
    display_name = display_name[:120]

    file_size = src.stat().st_size
    if file_size > limits.max_upload_bytes:
        raise ChallengeIntakeError(
            f"Challenge file exceeds maximum allowed size ({limits.max_upload_bytes} bytes)"
        )

    sha256, actual_size = compute_sha256(src)
    if actual_size > limits.max_upload_bytes:
        raise ChallengeIntakeError(
            f"Challenge file exceeds maximum allowed size ({limits.max_upload_bytes} bytes)"
        )

    detected_type = detect_file_type(src)
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    dirs = _ensure_storage_dirs(root)
    initialize_database(db_path)

    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT id, sha256 FROM challenges WHERE sha256 = ?",
            (sha256,),
        ).fetchone()
        if existing is not None:
            raise DuplicateChallengeError(sha256=sha256, existing_id=existing["id"])

    # Enforce disk-space guard before copying originals or extracting archives.
    # Never auto-deletes files; logs rejection in system_events if threshold violated.
    try:
        with get_connection(db_path) as guard_conn:
            enforce_disk_space(
                dirs["originals"],
                required_bytes=actual_size * 2,
                conn=guard_conn,
                action="challenge_intake",
                actor="challenge_intake",
            )
            guard_conn.commit()
    except DiskSpaceError as exc:
        raise ChallengeIntakeError(str(exc)) from exc

    challenge_uid = f"chal-{secrets.token_hex(6)}"
    now_str = format_utc(utc_now())

    original_dir = dirs["originals"] / challenge_uid
    original_dir.mkdir(parents=True, exist_ok=False)
    original_dest = original_dir / safe_filename
    shutil.copyfile(src, original_dest)
    try:
        os.chmod(original_dest, 0o444)
    except OSError:
        pass

    workspace_rel = f"workspace/challenges/{challenge_uid}"
    workspace_dir = dirs["workspaces"] / challenge_uid
    files_dir = workspace_dir / "files"

    status = "ready"
    error_message: str | None = None
    file_records: list[dict] = []
    events: list[tuple[str, str]] = [
        (
            "registered",
            f"Registered {safe_filename} ({actual_size} bytes, type={detected_type}, sha256={sha256})",
        )
    ]

    try:
        if detected_type == "zip":
            file_records = _extract_zip_safely(original_dest, files_dir, limits)
            events.append(
                ("extracted", f"Validated and extracted {len(file_records)} file(s) from ZIP archive")
            )
        elif detected_type in NON_EXTRACTED_ARCHIVE_TYPES:
            status = "registered"
            files_dir.mkdir(parents=True, exist_ok=True)
            copied = files_dir / safe_filename
            shutil.copyfile(original_dest, copied)
            try:
                os.chmod(copied, 0o644)
            except OSError:
                pass
            file_records = [
                {
                    "relative_path": safe_filename,
                    "sha256": sha256,
                    "file_size": actual_size,
                    "detected_type": detected_type,
                }
            ]
            events.append(
                (
                    "archive_preserved",
                    f"Archive type '{detected_type}' is not auto-extracted; original file preserved",
                )
            )
        else:
            files_dir.mkdir(parents=True, exist_ok=True)
            copied = files_dir / safe_filename
            shutil.copyfile(original_dest, copied)
            try:
                os.chmod(copied, 0o644)
            except OSError:
                pass
            file_records = [
                {
                    "relative_path": safe_filename,
                    "sha256": sha256,
                    "file_size": actual_size,
                    "detected_type": detected_type,
                }
            ]
            events.append(("workspace_created", f"Isolated workspace created with {safe_filename}"))
    except ArchiveValidationError as exc:
        status = "rejected"
        error_message = str(exc)[:1000]
        workspace_rel = None
        if workspace_dir.exists():
            shutil.rmtree(workspace_dir)
        events.append(("rejected", error_message))

    with get_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        dup = conn.execute(
            "SELECT id FROM challenges WHERE sha256 = ?", (sha256,)
        ).fetchone()
        if dup is not None:
            conn.rollback()
            if workspace_dir.exists():
                shutil.rmtree(workspace_dir)
            if original_dir.exists():
                try:
                    os.chmod(original_dest, 0o644)
                except OSError:
                    pass
                shutil.rmtree(original_dir)
            raise DuplicateChallengeError(sha256=sha256, existing_id=dup["id"])

        cursor = conn.execute(
            """INSERT INTO challenges (
                   challenge_uid, name, original_filename, sha256,
                   file_size, detected_type, category, status,
                   created_at, workspace_path, error
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                challenge_uid,
                display_name,
                safe_filename,
                sha256,
                actual_size,
                detected_type,
                category,
                status,
                now_str,
                workspace_rel,
                error_message,
            ),
        )
        challenge_id = cursor.lastrowid

        for rec in file_records:
            conn.execute(
                """INSERT INTO challenge_files (
                       challenge_id, relative_path, sha256, file_size, detected_type
                   ) VALUES (?, ?, ?, ?, ?)""",
                (
                    challenge_id,
                    rec["relative_path"],
                    rec["sha256"],
                    rec["file_size"],
                    rec["detected_type"],
                ),
            )

        for event_name, details in events:
            conn.execute(
                """INSERT INTO challenge_events (challenge_id, event, details, created_at)
                   VALUES (?, ?, ?, ?)""",
                (challenge_id, event_name, details, now_str),
            )

        conn.commit()

    metadata_payload = {
        "id": challenge_id,
        "challenge_uid": challenge_uid,
        "name": display_name,
        "original_filename": safe_filename,
        "sha256": sha256,
        "file_size": actual_size,
        "detected_type": detected_type,
        "category": category,
        "status": status,
        "created_at": now_str,
        "workspace_path": workspace_rel,
        "error": error_message,
        "file_count": len(file_records),
    }

    _write_json_file(dirs["metadata"] / f"{challenge_uid}.json", metadata_payload)

    if status != "rejected" and workspace_dir.exists():
        _write_json_file(workspace_dir / "metadata.json", metadata_payload)
        _write_json_file(
            workspace_dir / "manifest.json",
            {
                "challenge_id": challenge_id,
                "challenge_uid": challenge_uid,
                "archive_sha256": sha256,
                "files": file_records,
            },
        )
        _write_json_file(
            workspace_dir / "status.json",
            {
                "challenge_id": challenge_id,
                "challenge_uid": challenge_uid,
                "status": status,
                "analysis_status": "pending",
                "updated_at": now_str,
            },
        )

    return metadata_payload
