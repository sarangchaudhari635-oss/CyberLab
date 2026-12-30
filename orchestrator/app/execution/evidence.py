"""Immutable evidence store with SHA-256 integrity checks and chain of custody."""

import hashlib
import json
import os
from pathlib import Path
import secrets

from ...resource_config import enforce_disk_space
from ..database import format_utc, utc_now
from .models import (
    ExecutionNotFoundError,
    ExecutionValidationError,
    validate_evidence_id,
    validate_execution_id,
)

DEFAULT_EVIDENCE_ROOT = Path(__file__).resolve().parents[3] / "workspace" / "evidence"
MAX_EVIDENCE_BYTES = 65536


def _decode_evidence(row) -> dict:
    data = dict(row)
    try:
        data["custody_events"] = json.loads(data.pop("custody_events_json", "[]"))
    except (TypeError, json.JSONDecodeError):
        data["custody_events"] = []
    return data


class EvidenceStore:
    def __init__(self, evidence_root: Path | None = None):
        self.evidence_root = Path(evidence_root) if evidence_root is not None else DEFAULT_EVIDENCE_ROOT

    def _safe_target(self, execution_id: str, evidence_id: str) -> tuple[Path, str]:
        eid = validate_execution_id(execution_id)
        vid = validate_evidence_id(evidence_id)
        root = self.evidence_root.resolve()
        target_path = (root / eid / f"{vid}.json").resolve()
        target_path.relative_to(root)
        return target_path, f"workspace/evidence/{eid}/{vid}.json"

    def store_evidence(
        self, conn, *, execution_id: str, workflow_run_id: str | None, domain: str,
        challenge_id: int | None, lab_id: int | None, target_id: int | None,
        evidence_category: str, collection_method: str, payload: dict,
        hypothesis_id: int | None = None, finding_id: int | None = None,
        test_plan_ref: str | None = None, actor: str = "broker",
    ) -> dict:
        validate_execution_id(execution_id)
        evidence_id = f"ev-{secrets.token_hex(6)}"
        target_path, storage_ref = self._safe_target(execution_id, evidence_id)
        content_bytes = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8", errors="replace")
        if len(content_bytes) > MAX_EVIDENCE_BYTES:
            content_bytes = json.dumps(
                {"truncated": True, "preview": content_bytes[: MAX_EVIDENCE_BYTES - 128].decode("utf-8", errors="replace")},
                sort_keys=True,
            ).encode("utf-8")
        enforce_disk_space(self.evidence_root, required_bytes=len(content_bytes), action="evidence_store", actor=actor)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(content_bytes)
        try:
            os.chmod(target_path, 0o444)
        except OSError:
            pass
        sha256 = hashlib.sha256(content_bytes).hexdigest()
        now_str = format_utc(utc_now())
        custody = [{"event": "collected", "actor": actor, "timestamp": now_str, "sha256": sha256, "method": collection_method}]
        conn.execute(
            """INSERT INTO evidence_records (
                   evidence_id, execution_id, workflow_run_id, domain,
                   challenge_id, lab_id, target_id, evidence_category,
                   sha256, storage_reference, file_size, collection_method,
                   hypothesis_id, finding_id, test_plan_ref,
                   verification_status, custody_events_json, created_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'not_tested', ?, ?)""",
            (
                evidence_id, execution_id, workflow_run_id, domain,
                challenge_id, lab_id, target_id, evidence_category[:64],
                sha256, storage_ref, len(content_bytes), collection_method[:64],
                hypothesis_id, finding_id, test_plan_ref, json.dumps(custody), now_str,
            ),
        )
        return self.get_evidence(conn, evidence_id)

    def get_evidence(self, conn, evidence_id: str) -> dict:
        vid = validate_evidence_id(evidence_id)
        row = conn.execute("SELECT * FROM evidence_records WHERE evidence_id = ?", (vid,)).fetchone()
        if row is None:
            raise ExecutionNotFoundError(f"Evidence record not found: {vid}")
        return _decode_evidence(row)

    def list_evidence(self, conn, *, execution_id: str | None = None, limit: int = 50) -> list[dict]:
        if execution_id:
            validate_execution_id(execution_id)
            rows = conn.execute(
                "SELECT * FROM evidence_records WHERE execution_id = ? ORDER BY created_at DESC LIMIT ?",
                (execution_id, limit),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM evidence_records ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [_decode_evidence(r) for r in rows]

    def verify_integrity(self, conn, evidence_id: str, *, actor: str = "operator") -> dict:
        rec = self.get_evidence(conn, evidence_id)
        target_path, _ = self._safe_target(rec["execution_id"], rec["evidence_id"])
        now_str = format_utc(utc_now())
        if not target_path.exists():
            custody = list(rec["custody_events"])
            custody.append({"event": "integrity_check_failed", "actor": actor, "timestamp": now_str, "reason": "artifact_missing"})
            conn.execute("UPDATE evidence_records SET custody_events_json = ? WHERE evidence_id = ?", (json.dumps(custody), rec["evidence_id"]))
            return {"evidence_id": rec["evidence_id"], "integrity_ok": False, "reason": "artifact_missing", "expected_sha256": rec["sha256"], "actual_sha256": None}
        actual_sha = hashlib.sha256(target_path.read_bytes()).hexdigest()
        ok = actual_sha == rec["sha256"]
        custody = list(rec["custody_events"])
        custody.append({"event": "integrity_check_passed" if ok else "integrity_check_failed", "actor": actor, "timestamp": now_str, "actual_sha256": actual_sha})
        conn.execute("UPDATE evidence_records SET custody_events_json = ? WHERE evidence_id = ?", (json.dumps(custody), rec["evidence_id"]))
        return {"evidence_id": rec["evidence_id"], "integrity_ok": ok, "reason": None if ok else "sha256_mismatch", "expected_sha256": rec["sha256"], "actual_sha256": actual_sha}

    def link_evidence(self, conn, evidence_id: str, *, hypothesis_id: int | None = None, finding_id: int | None = None) -> dict:
        rec = self.get_evidence(conn, evidence_id)
        if hypothesis_id is not None:
            if conn.execute("SELECT 1 FROM research_hypotheses WHERE id = ?", (hypothesis_id,)).fetchone() is None:
                raise ExecutionValidationError(f"Hypothesis {hypothesis_id} not found")
            conn.execute("UPDATE evidence_records SET hypothesis_id = ? WHERE evidence_id = ?", (hypothesis_id, rec["evidence_id"]))
        if finding_id is not None:
            if conn.execute("SELECT 1 FROM research_findings WHERE id = ?", (finding_id,)).fetchone() is None:
                raise ExecutionValidationError(f"Finding {finding_id} not found")
            conn.execute("UPDATE evidence_records SET finding_id = ? WHERE evidence_id = ?", (finding_id, rec["evidence_id"]))
        return self.get_evidence(conn, rec["evidence_id"])
