"""Vault-jailed, atomic Markdown storage with disk-space and overwrite guards."""

import hashlib
import os
from pathlib import Path, PurePosixPath
import tempfile

from ...resource_config import DiskSpaceError, enforce_disk_space
from .metadata import parse_markdown, render_markdown
from .models import (
    KnowledgeConflictError,
    KnowledgeSecurityError,
    KnowledgeValidationError,
    RECORD_TYPE_DIRS,
)

DEFAULT_VAULT_ROOT = Path(__file__).resolve().parents[3] / "AI Ecosystem"
_ALLOWED_ROOT_DIRS = {folder for folder, _ in RECORD_TYPE_DIRS.values()}


class MarkdownVaultStore:
    """Confines all Markdown reads and writes strictly inside `AI Ecosystem/`."""

    def __init__(self, vault_root: Path | None = None):
        self.vault_root = Path(vault_root) if vault_root is not None else DEFAULT_VAULT_ROOT

    def _resolve_safe_path(self, relative_path: str) -> Path:
        if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
            raise KnowledgeSecurityError("Invalid vault path")
        if "\\" in relative_path or relative_path.startswith("/"):
            raise KnowledgeSecurityError("Vault path must be relative POSIX")
        if len(relative_path) >= 2 and relative_path[1] == ":" and relative_path[0].isalpha():
            raise KnowledgeSecurityError("Windows drive paths are not allowed")

        parts = relative_path.split("/")
        for part in parts:
            if not part or part in {".", ".."}:
                raise KnowledgeSecurityError("Path traversal is not allowed in vault")
            if part.endswith((" ", ".")):
                raise KnowledgeSecurityError("Unsafe trailing character in vault path")

        if not parts[-1].lower().endswith(".md"):
            raise KnowledgeSecurityError("Only Markdown (.md) notes are permitted")

        if not any(relative_path.startswith(prefix + "/") for prefix in _ALLOWED_ROOT_DIRS):
            raise KnowledgeSecurityError("Vault path is outside approved record directories")

        root = self.vault_root.resolve()
        candidate = root / Path(*PurePosixPath(relative_path).parts)
        if candidate.is_symlink():
            raise KnowledgeSecurityError("Symlinks are not allowed inside the vault")
        resolved = candidate.resolve()
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise KnowledgeSecurityError("Resolved path escapes AI Ecosystem vault") from exc
        return resolved

    def _atomic_write(self, target: Path, content: bytes) -> None:
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp-", suffix=".md")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, target)
        except BaseException:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def write_new(self, relative_path: str, frontmatter: dict, body: str) -> tuple[str, int]:
        target = self._resolve_safe_path(relative_path)
        if target.exists():
            raise KnowledgeConflictError(f"Knowledge note already exists: {relative_path}")
        content = render_markdown(frontmatter, body).encode("utf-8")
        try:
            enforce_disk_space(self.vault_root, required_bytes=len(content), action="knowledge_create", actor="knowledge_store")
        except DiskSpaceError as exc:
            raise KnowledgeValidationError(str(exc)) from exc
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            raise KnowledgeConflictError(f"Knowledge note already exists: {relative_path}")
        self._atomic_write(target, content)
        return hashlib.sha256(content).hexdigest(), len(content)

    def write_update(
        self,
        relative_path: str,
        frontmatter: dict,
        body: str,
        *,
        expected_sha256: str | None = None,
    ) -> tuple[str, int]:
        target = self._resolve_safe_path(relative_path)
        if not target.exists():
            raise KnowledgeConflictError(f"Knowledge note missing on disk: {relative_path}")
        if expected_sha256 is not None:
            current_sha = hashlib.sha256(target.read_bytes()).hexdigest()
            if current_sha != expected_sha256:
                raise KnowledgeConflictError("Markdown file was modified externally; refusing overwrite")
        content = render_markdown(frontmatter, body).encode("utf-8")
        try:
            enforce_disk_space(self.vault_root, required_bytes=len(content), action="knowledge_update", actor="knowledge_store")
        except DiskSpaceError as exc:
            raise KnowledgeValidationError(str(exc)) from exc
        self._atomic_write(target, content)
        return hashlib.sha256(content).hexdigest(), len(content)

    def read(self, relative_path: str) -> tuple[dict, str, str]:
        target = self._resolve_safe_path(relative_path)
        raw = target.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        fm, body = parse_markdown(raw.decode("utf-8"))
        return fm, body, sha
