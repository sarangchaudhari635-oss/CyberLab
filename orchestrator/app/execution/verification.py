"""Deterministic evidence verification and finding-confirmation gate."""

import hashlib
import json
import secrets

from ..database import format_utc, utc_now
from .evidence import EvidenceStore
from .models import ExecutionNotFoundError, VERIFICATION_STATUSES, validate_verification_id


def _record_evaluation(conn, *, evidence_id: str, execution_id: str, previous_status: str | None, new_status: str, evaluator: str, criteria: dict, rationale: str) -> str:
    eval_id = f"eval-{secrets.token_hex(6)}"
    now_str = format_utc(utc_now())
    conn.execute(
        """INSERT INTO evidence_evaluations (
               evaluation_id, evidence_id, execution_id, previous_status,
               new_status, evaluator, criteria_json, rationale, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (eval_id, evidence_id, execution_id, previous_status, new_status, evaluator[:64], json.dumps(criteria, sort_keys=True), rationale[:1000], now_str),
    )
    conn.execute("UPDATE evidence_records SET verification_status = ? WHERE evidence_id = ?", (new_status, evidence_id))
    return eval_id


class VerificationEngine:
    def __init__(self, evidence_store: EvidenceStore):
        self.evidence_store = evidence_store

    def evaluate_execution(self, conn, *, exec_row: dict, evidence_list: list[dict], execution_result: dict, evaluator: str = "deterministic_verifier") -> dict:
        domain, exec_id, exec_state = exec_row["domain"], exec_row["execution_id"], exec_row["state"]
        all_intact = bool(evidence_list)
        for ev in evidence_list:
            if not self.evidence_store.verify_integrity(conn, ev["evidence_id"], actor=evaluator)["integrity_ok"]:
                all_intact = False

        if domain == "ctf":
            status, criteria_passed, criteria, rationale = self._eval_ctf(exec_row=exec_row, exec_state=exec_state, result=execution_result, evidence_count=len(evidence_list), all_intact=all_intact)
        else:
            status, criteria_passed, criteria, rationale = self._eval_research(exec_row=exec_row, exec_state=exec_state, result=execution_result, evidence_list=evidence_list, all_intact=all_intact)

        assert status in VERIFICATION_STATUSES
        for ev in evidence_list:
            _record_evaluation(conn, evidence_id=ev["evidence_id"], execution_id=exec_id, previous_status=ev.get("verification_status"), new_status=status, evaluator=evaluator, criteria=criteria, rationale=rationale)

        ver_id = f"ver-{secrets.token_hex(6)}"
        now_str = format_utc(utc_now())
        conn.execute(
            """INSERT INTO verification_records (
                   verification_id, execution_id, domain, challenge_id,
                   lab_id, target_id, hypothesis_id, finding_id,
                   evidence_ids_json, status, criteria_passed, criteria_json,
                   rationale, evaluator, created_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                ver_id, exec_id, domain, exec_row.get("challenge_id"),
                exec_row.get("lab_id"), exec_row.get("target_id"),
                exec_row.get("hypothesis_id"),
                evidence_list[0].get("finding_id") if evidence_list else None,
                json.dumps([e["evidence_id"] for e in evidence_list]),
                status, 1 if criteria_passed else 0,
                json.dumps(criteria, sort_keys=True), rationale[:1000], evaluator, now_str,
            ),
        )
        return self.get_verification(conn, ver_id)

    def _eval_ctf(self, *, exec_row, exec_state, result, evidence_count, all_intact):
        params = exec_row.get("parameters") or {}
        candidate_flags = list(result.get("candidate_flags") or [])
        expected_sha = (params.get("expected_flag_sha256") or "").strip().lower()
        flag_matched = bool(
            expected_sha
            and any(hashlib.sha256(str(f).encode("utf-8")).hexdigest() == expected_sha for f in candidate_flags)
        )
        criteria = {
            "test_executed": exec_state == "completed",
            "evidence_collected": evidence_count > 0,
            "evidence_integrity_ok": all_intact,
            "candidate_flag_found": bool(candidate_flags),
            "deterministic_flag_match": flag_matched,
        }
        if not criteria["test_executed"]:
            return "test_failed", False, criteria, f"Execution ended in state={exec_state}"
        if not criteria["evidence_collected"] or not all_intact:
            return "inconclusive", False, criteria, "Missing or tampered evidence"
        if flag_matched:
            return "confirmed", True, criteria, "Candidate flag SHA-256 matched expected_flag_sha256"
        if candidate_flags:
            return "candidate", False, criteria, "Candidate flag discovered; deterministic verification not satisfied"
        return "test_passed", True, criteria, "Controlled CTF analysis completed with intact evidence"

    def _eval_research(self, *, exec_row, exec_state, result, evidence_list, all_intact):
        criteria = {
            "scope_authorized": exec_row.get("scope_id") is not None,
            "approval_granted": (exec_row.get("approval_id") is not None) if exec_row.get("approval_required_flag") else True,
            "test_executed": exec_state == "completed",
            "evidence_collected": len(evidence_list) > 0,
            "evidence_integrity_ok": all_intact,
            "deterministic_criteria_met": bool(result.get("verification_criteria_met") is True),
            "reproducible": bool(result.get("reproducible") is True),
            "evidence_linked": any(e.get("hypothesis_id") is not None or e.get("finding_id") is not None for e in evidence_list),
        }
        if not criteria["test_executed"]:
            return "test_failed", False, criteria, f"Verification execution ended in state={exec_state}"
        if not criteria["evidence_collected"] or not all_intact:
            return "inconclusive", False, criteria, "Evidence missing or failed SHA-256 integrity check"
        if result.get("contradictory") is True:
            return "rejected", False, criteria, "Observed evidence contradicts the hypothesis"
        if all(criteria.values()):
            return "confirmed", True, criteria, "All deterministic verification criteria and evidence checks passed"
        return "inconclusive", False, criteria, "Insufficient deterministic evidence to confirm vulnerability"

    def get_verification(self, conn, verification_id: str) -> dict:
        vid = validate_verification_id(verification_id)
        row = conn.execute("SELECT * FROM verification_records WHERE verification_id = ?", (vid,)).fetchone()
        if row is None:
            raise ExecutionNotFoundError(f"Verification record not found: {vid}")
        data = dict(row)
        data["criteria_passed"] = bool(data["criteria_passed"])
        try:
            data["evidence_ids"] = json.loads(data.pop("evidence_ids_json", "[]"))
        except (TypeError, json.JSONDecodeError):
            data["evidence_ids"] = []
        try:
            data["criteria"] = json.loads(data.pop("criteria_json", "{}"))
        except (TypeError, json.JSONDecodeError):
            data["criteria"] = {}
        return data
