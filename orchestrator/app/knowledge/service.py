"""Cohesive service layer uniting validation, kill switch, Markdown store, and SQLite index."""

import json
from pathlib import Path

from ...kill_switch import get_system_state
from ..database import format_utc, get_connection, utc_now
from .markdown_store import MarkdownVaultStore
from .metadata import generate_record_id, slugify_title
from .models import (
    KnowledgeConflictError,
    KnowledgeCreateRequest,
    KnowledgeNotFoundError,
    KnowledgeUpdateRequest,
    RECORD_TYPE_DIRS,
    enforce_research_evidence_rules,
    screen_for_secrets,
    validate_links,
    validate_metadata,
    validate_record_id,
    validate_record_type,
    validate_status,
    validate_tags,
)
from .repository import KnowledgeRepository


class KnowledgeService:
    def __init__(self, vault_root: Path | None = None, db_path: Path | None = None):
        self.store = MarkdownVaultStore(vault_root=vault_root)
        self.repo = KnowledgeRepository()
        self.db_path = db_path

    def _build_frontmatter(self, *, record_id, record_type, title, status, category, tags, metadata, version, created_at, updated_at) -> dict:
        fm: dict = {
            "record_id": record_id,
            "record_type": record_type,
            "title": title,
            "status": status,
        }
        if category:
            fm["category"] = category
        fm["tags"] = tags
        fm["version"] = version
        fm["created_at"] = created_at
        fm["updated_at"] = updated_at
        for k, v in metadata.items():
            if k not in fm:
                fm[k] = v
        return fm

    def create_record(self, req: KnowledgeCreateRequest, *, conn=None, check_kill_switch: bool = True) -> dict:
        record_type = validate_record_type(req.record_type)
        title = req.title.strip()
        if not title:
            raise ValueError("Title cannot be blank")
        category = req.category.strip().lower() if req.category else None
        status = validate_status(record_type, req.status)
        tags = validate_tags(req.tags)
        metadata = validate_metadata(req.metadata)
        links = validate_links(req.links)
        enforce_research_evidence_rules(record_type, status, metadata)
        screen_for_secrets(title, context="title")
        screen_for_secrets(req.body, context="body")
        screen_for_secrets(json.dumps(metadata), context="metadata")

        def _do(c) -> dict:
            if check_kill_switch:
                has_sc = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_control'").fetchone()
                if has_sc is not None and get_system_state(conn=c)["stopped"]:
                    raise RuntimeError("Global kill switch is active")
            record_id = generate_record_id(record_type)
            folder, _ = RECORD_TYPE_DIRS[record_type]
            relative_path = f"{folder}/{record_id}-{slugify_title(title)}.md"
            now_str = format_utc(utc_now())
            fm = self._build_frontmatter(
                record_id=record_id, record_type=record_type, title=title, status=status,
                category=category, tags=tags, metadata=metadata, version=1,
                created_at=now_str, updated_at=now_str,
            )
            sha256, _ = self.store.write_new(relative_path, fm, req.body)
            self.repo.insert_record(c, {
                "record_id": record_id, "record_type": record_type, "title": title,
                "relative_path": relative_path, "status": status, "category": category,
                "tags": tags, "metadata": metadata, "version": 1, "sha256": sha256,
                "created_at": now_str, "updated_at": now_str,
            }, links)
            result = self.repo.get_record(c, record_id)
            result["body"] = req.body.rstrip() + ("\n" if req.body else "")
            result["frontmatter"] = fm
            return result

        if conn is not None:
            return _do(conn)
        with get_connection(self.db_path) as own_conn:
            own_conn.execute("BEGIN IMMEDIATE")
            res = _do(own_conn)
            own_conn.commit()
            return res

    def get_record(self, record_id: str, *, conn=None) -> dict:
        rid = validate_record_id(record_id)
        def _do(c) -> dict:
            rec = self.repo.get_record(c, rid)
            if rec is None:
                raise KnowledgeNotFoundError(f"Knowledge record not found: {rid}")
            fm, body, disk_sha = self.store.read(rec["relative_path"])
            rec["frontmatter"] = fm
            rec["body"] = body
            rec["disk_sha256"] = disk_sha
            rec["integrity_ok"] = disk_sha == rec["sha256"]
            return rec
        if conn is not None:
            return _do(conn)
        with get_connection(self.db_path) as own_conn:
            return _do(own_conn)

    def update_record(self, record_id: str, req: KnowledgeUpdateRequest, *, conn=None, check_kill_switch: bool = True) -> dict:
        rid = validate_record_id(record_id)
        def _do(c) -> dict:
            if check_kill_switch:
                has_sc = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_control'").fetchone()
                if has_sc is not None and get_system_state(conn=c)["stopped"]:
                    raise RuntimeError("Global kill switch is active")
            existing = self.repo.get_record(c, rid)
            if existing is None:
                raise KnowledgeNotFoundError(f"Knowledge record not found: {rid}")
            if req.expected_version is not None and existing["version"] != req.expected_version:
                raise KnowledgeConflictError(f"Version conflict: expected {req.expected_version}, current is {existing['version']}")
            _, current_body, disk_sha = self.store.read(existing["relative_path"])
            if disk_sha != existing["sha256"]:
                raise KnowledgeConflictError("Markdown file checksum mismatch with index; refusing overwrite")
            title = req.title.strip() if req.title is not None else existing["title"]
            if not title:
                raise ValueError("Title cannot be blank")
            category = req.category.strip().lower() if req.category is not None else existing.get("category")
            status = validate_status(existing["record_type"], req.status if req.status is not None else existing.get("status"))
            tags = validate_tags(req.tags) if req.tags is not None else existing["tags"]
            metadata = validate_metadata(req.metadata) if req.metadata is not None else existing["metadata"]
            links = validate_links(req.links) if req.links is not None else None
            body = req.body if req.body is not None else current_body
            enforce_research_evidence_rules(existing["record_type"], status, metadata)
            screen_for_secrets(title, context="title")
            screen_for_secrets(body, context="body")
            screen_for_secrets(json.dumps(metadata), context="metadata")
            new_version = existing["version"] + 1
            now_str = format_utc(utc_now())
            fm = self._build_frontmatter(
                record_id=rid, record_type=existing["record_type"], title=title, status=status,
                category=category, tags=tags, metadata=metadata, version=new_version,
                created_at=existing["created_at"], updated_at=now_str,
            )
            new_sha, _ = self.store.write_update(existing["relative_path"], fm, body, expected_sha256=disk_sha)
            changed = self.repo.update_record(c, {
                "record_id": rid, "record_type": existing["record_type"], "title": title,
                "relative_path": existing["relative_path"], "status": status, "category": category,
                "tags": tags, "metadata": metadata, "version": new_version, "sha256": new_sha,
                "created_at": existing["created_at"], "updated_at": now_str,
            }, links)
            if changed != 1:
                raise KnowledgeConflictError("Concurrent update conflict")
            result = self.repo.get_record(c, rid)
            result["frontmatter"] = fm
            result["body"] = body.rstrip() + ("\n" if body else "")
            return result
        if conn is not None:
            return _do(conn)
        with get_connection(self.db_path) as own_conn:
            own_conn.execute("BEGIN IMMEDIATE")
            res = _do(own_conn)
            own_conn.commit()
            return res

    def list_records(self, *, conn=None, **kwargs) -> list[dict]:
        if conn is not None:
            return self.repo.list_records(conn, **kwargs)
        with get_connection(self.db_path) as own_conn:
            return self.repo.list_records(own_conn, **kwargs)

    def search_records(self, *, conn=None, **kwargs) -> list[dict]:
        if conn is not None:
            return self.repo.search_records(conn, **kwargs)
        with get_connection(self.db_path) as own_conn:
            return self.repo.search_records(own_conn, **kwargs)

    def get_related(self, record_id: str, *, limit: int = 50, conn=None) -> list[dict]:
        rid = validate_record_id(record_id)
        def _do(c) -> list[dict]:
            if self.repo.get_record(c, rid) is None:
                raise KnowledgeNotFoundError(f"Knowledge record not found: {rid}")
            return self.repo.find_related(c, rid, limit=limit)
        if conn is not None:
            return _do(conn)
        with get_connection(self.db_path) as own_conn:
            return _do(own_conn)
