"""Deterministic step execution handlers bridging existing platform subsystems."""

import json
import re
import secrets

from ...scope_engine import validate_scope_request
from ..agents import AgentRunCreateRequest, AgentRuntime
from ..database import format_utc, utc_now
from ..knowledge import KnowledgeService
from ..knowledge.models import KnowledgeCreateRequest, KnowledgeLinkInput


class ApprovalRequiredSignal(Exception):
    def __init__(self, message: str, approval_id: int | None = None):
        super().__init__(message)
        self.approval_id = approval_id


class ScopeDeniedSignal(Exception):
    def __init__(self, message: str, decision: dict):
        super().__init__(message)
        self.decision = decision


def _append_unique(conn, run_id: str, column: str, value) -> None:
    if value is None:
        return
    row = conn.execute(f"SELECT {column} FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
    if row is None:
        return
    try:
        items = json.loads(row[column] or "[]")
    except (TypeError, json.JSONDecodeError):
        items = []
    if value not in items:
        items.append(value)
        conn.execute(
            f"UPDATE workflow_runs SET {column} = ?, updated_at = ? WHERE run_id = ?",
            (json.dumps(items), format_utc(utc_now()), run_id),
        )


def _find_existing_knowledge(conn, *, record_type: str, wf_run_id: str, step_id: str) -> str | None:
    rows = conn.execute(
        "SELECT record_id, metadata_json FROM knowledge_records WHERE record_type = ?",
        (record_type,),
    ).fetchall()
    for row in rows:
        try:
            meta = json.loads(row["metadata_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            continue
        if meta.get("workflow_run_id") == wf_run_id and meta.get("workflow_step_id") == step_id:
            return row["record_id"]
    return None


def _get_step_outputs(conn, run_id: str) -> dict[str, dict]:
    rows = conn.execute(
        "SELECT step_id, output_json FROM workflow_steps WHERE run_id = ? AND state = 'completed'",
        (run_id,),
    ).fetchall()
    out: dict[str, dict] = {}
    for r in rows:
        try:
            out[r["step_id"]] = json.loads(r["output_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            out[r["step_id"]] = {}
    return out


class WorkflowStepExecutor:
    def __init__(self, *, agent_runtime: AgentRuntime, knowledge_service: KnowledgeService, execution_broker=None):
        self.agent_runtime = agent_runtime
        self.knowledge_service = knowledge_service
        self.execution_broker = execution_broker

    def execute_step(self, conn, *, wf_run: dict, step: dict, actor: str = "scheduler") -> dict:
        stype = step["step_type"]
        handler = getattr(self, f"_exec_{stype}", None)
        if handler is None:
            raise ValueError(f"Unsupported workflow step_type: {stype!r}")
        return handler(conn, wf_run, step, actor)

    def _exec_knowledge_retrieve(self, conn, wf_run: dict, _step: dict, _actor: str) -> dict:
        records: list[dict] = []
        if wf_run.get("challenge_id") is not None:
            records.extend(self.knowledge_service.search_records(conn=conn, entity_type="challenge", entity_id=str(wf_run["challenge_id"]), limit=5))
        if wf_run.get("target_id") is not None:
            records.extend(self.knowledge_service.search_records(conn=conn, entity_type="target", entity_id=str(wf_run["target_id"]), limit=5))
        stop = {"the", "and", "for", "with", "from", "that", "this", "using", "check", "analyze"}
        for kw in [t for t in re.findall(r"[A-Za-z0-9_-]{3,}", wf_run["objective"]) if t.lower() not in stop][:5]:
            records.extend(self.knowledge_service.search_records(conn=conn, query=kw, limit=5))
        seen: list[str] = []
        for rec in records:
            rid = rec["record_id"]
            if rid not in seen:
                seen.append(rid)
                _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", rid)
        return {"knowledge_refs": seen[:10], "count": len(seen[:10])}

    def _exec_agent_execute(self, conn, wf_run: dict, step: dict, actor: str) -> dict:
        agent_id = step.get("agent_id")
        if not agent_id:
            raise ValueError(f"Step '{step['step_id']}' missing agent_id")
        budget = wf_run.get("budget") or {}
        req = AgentRunCreateRequest(
            agent_id=agent_id,
            objective=f"[{wf_run['workflow_id']}/{step['step_id']}] {wf_run['objective']}"[:2000],
            task_id=wf_run.get("task_id"),
            challenge_id=wf_run.get("challenge_id"),
            lab_id=wf_run.get("lab_id"),
            target_id=wf_run.get("target_id"),
            scope_id=wf_run.get("scope_id"),
            provider=wf_run.get("provider_name") or "mock",
            model=wf_run.get("model_name"),
            max_iterations=budget.get("max_agent_iterations"),
            max_duration_seconds=budget.get("max_duration_seconds"),
            auto_execute=False,
        )
        created = self.agent_runtime.create_run(conn, req, actor=actor)
        finished = self.agent_runtime.execute_run(conn, created["run_id"], actor=actor)
        _append_unique(conn, wf_run["run_id"], "agent_run_refs_json", finished["run_id"])
        for kref in finished.get("knowledge_refs") or []:
            _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", kref)
        conn.execute("UPDATE workflow_steps SET agent_run_id = ? WHERE id = ?", (finished["run_id"], step["id"]))
        if finished["state"] == "waiting_approval":
            raise ApprovalRequiredSignal(f"Agent run {finished['run_id']} waiting for approval")
        if finished["state"] != "completed":
            raise RuntimeError(f"Agent run {finished['run_id']} ended in state={finished['state']}")
        return {"agent_run_id": finished["run_id"], "agent_id": agent_id, "state": finished["state"], "output": finished.get("output")}

    def _exec_knowledge_extract(self, conn, wf_run: dict, step: dict, _actor: str) -> dict:
        existing = _find_existing_knowledge(conn, record_type="knowledge_note", wf_run_id=wf_run["run_id"], step_id=step["step_id"])
        if existing:
            _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", existing)
            return {"knowledge_record_id": existing, "deduplicated": True}
        links: list[KnowledgeLinkInput] = []
        if wf_run.get("challenge_id"):
            links.append(KnowledgeLinkInput(target_type="challenge", target_id=str(wf_run["challenge_id"]), relation="relates_to"))
        if wf_run.get("target_id"):
            links.append(KnowledgeLinkInput(target_type="target", target_id=str(wf_run["target_id"]), relation="targets"))
        rec = self.knowledge_service.create_record(
            KnowledgeCreateRequest(
                record_type="knowledge_note",
                title=f"Workflow Summary {wf_run['run_id']}",
                category=wf_run["domain"][:32],
                tags=["workflow-summary", wf_run["domain"].replace("_", "-")],
                metadata={"workflow_run_id": wf_run["run_id"], "workflow_step_id": step["step_id"], "workflow_id": wf_run["workflow_id"], "research_status": wf_run.get("research_status") or "completed"},
                body=f"## Workflow Extraction\n\n- Workflow: `{wf_run['workflow_id']}` (`{wf_run['run_id']}`)\n- Objective: {wf_run['objective']}\n- Domain: `{wf_run['domain']}`\n- Automated extraction never marks findings confirmed or flags verified.\n",
                links=links,
            ),
            conn=conn, check_kill_switch=False,
        )
        _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", rec["record_id"])
        return {"knowledge_record_id": rec["record_id"], "deduplicated": False}

    def _exec_ctf_metadata(self, conn, wf_run: dict, _step: dict, _actor: str) -> dict:
        cid = wf_run.get("challenge_id")
        if not cid:
            raise ValueError("CTF workflow requires challenge_id")
        crow = conn.execute(
            "SELECT id, challenge_uid, name, original_filename, sha256, file_size, detected_type, category, status, workspace_path FROM challenges WHERE id = ?",
            (cid,),
        ).fetchone()
        if crow is None:
            raise ValueError(f"Challenge {cid} not found")
        files = [dict(r) for r in conn.execute("SELECT id, relative_path, sha256, file_size, detected_type FROM challenge_files WHERE challenge_id = ? ORDER BY id", (cid,)).fetchall()]
        conn.execute("UPDATE workflow_runs SET research_status = 'analysis_in_progress', updated_at = ? WHERE run_id = ?", (format_utc(utc_now()), wf_run["run_id"]))
        return {"challenge": dict(crow), "files": files}

    def _exec_ctf_static_analysis(self, conn, wf_run: dict, step: dict, _actor: str) -> dict:
        cid = wf_run["challenge_id"]
        files = (_get_step_outputs(conn, wf_run["run_id"]).get("retrieve_metadata") or {}).get("files") or []
        if not files:
            return {"status": "awaiting_input", "reason": "No registered challenge files available", "task_id": None}
        target_rel = files[0]["relative_path"]
        step_in = json.loads(step.get("input_json") or "{}") if isinstance(step.get("input_json"), str) else {}
        profile = step_in.get("analysis_profile") or "challenge_basic_inspection"
        existing = conn.execute(
            "SELECT id, task_id, status FROM analysis_runs WHERE challenge_id = ? AND target_relative_path = ? AND operation = ? ORDER BY id DESC LIMIT 1",
            (cid, target_rel, profile),
        ).fetchone()
        if existing is not None:
            return {"analysis_id": existing["id"], "analysis_task_id": existing["task_id"], "analysis_status": existing["status"], "reused": True}
        crow = conn.execute("SELECT category FROM challenges WHERE id = ?", (cid,)).fetchone()
        cat = crow["category"] if crow and crow["category"] in {"crypto", "forensics", "web", "reverse", "general"} else "general"
        tcur = conn.execute(
            "INSERT INTO tasks (name, category, operation, challenge_id, target_relative_path) VALUES (?, ?, ?, ?, ?)",
            (f"{profile}: {target_rel}"[:120], cat, profile, cid, target_rel),
        )
        tid = tcur.lastrowid
        acur = conn.execute(
            "INSERT INTO analysis_runs (challenge_id, task_id, operation, target_relative_path, status, created_at) VALUES (?, ?, ?, ?, 'queued', ?)",
            (cid, tid, profile, target_rel, format_utc(utc_now())),
        )
        return {"analysis_id": acur.lastrowid, "analysis_task_id": tid, "analysis_status": "queued", "profile": profile, "target_relative_path": target_rel}

    def _exec_ctf_evaluate_analysis(self, conn, wf_run: dict, _step: dict, _actor: str) -> dict:
        cid = wf_run["challenge_id"]
        runs = [dict(r) for r in conn.execute("SELECT id, operation, status, target_relative_path FROM analysis_runs WHERE challenge_id = ? ORDER BY id DESC LIMIT 10", (cid,)).fetchall()]
        arts = [dict(r) for r in conn.execute(
            "SELECT aa.id, aa.artifact_type, aa.relative_path, aa.sha256 FROM analysis_artifacts aa JOIN analysis_runs ar ON ar.id = aa.analysis_id WHERE ar.challenge_id = ? ORDER BY aa.id DESC LIMIT 20",
            (cid,),
        ).fetchall()]
        for a in arts:
            _append_unique(conn, wf_run["run_id"], "artifact_refs_json", f"artifact:{a['id']}")
        return {"analysis_runs": runs, "artifact_count": len(arts), "artifact_refs": [f"artifact:{a['id']}" for a in arts]}

    def _exec_ctf_candidate_eval(self, conn, wf_run: dict, _step: dict, _actor: str) -> dict:
        spec = _get_step_outputs(conn, wf_run["run_id"]).get("specialist_analysis") or {}
        candidate_flag = (spec.get("output") or {}).get("candidate_flag")
        status = "candidate_solution" if candidate_flag else "unsolved"
        conn.execute("UPDATE workflow_runs SET research_status = ?, updated_at = ? WHERE run_id = ?", (status, format_utc(utc_now()), wf_run["run_id"]))
        return {"research_status": status, "candidate_flag": candidate_flag, "verified_flag_status": "unverified"}

    def _exec_ctf_writeup(self, conn, wf_run: dict, step: dict, _actor: str) -> dict:
        existing = _find_existing_knowledge(conn, record_type="ctf_writeup", wf_run_id=wf_run["run_id"], step_id=step["step_id"])
        if existing:
            _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", existing)
            return {"writeup_record_id": existing, "deduplicated": True}
        eval_out = _get_step_outputs(conn, wf_run["run_id"]).get("candidate_evaluation") or {}
        rec = self.knowledge_service.create_record(
            KnowledgeCreateRequest(
                record_type="ctf_writeup",
                title=f"Writeup Draft - Challenge {wf_run['challenge_id']}",
                status="draft", category="general", tags=["ctf", "writeup", "draft"],
                metadata={"workflow_run_id": wf_run["run_id"], "workflow_step_id": step["step_id"], "challenge_id": wf_run["challenge_id"], "verified_flag_status": "unverified"},
                body=f"## Draft CTF Writeup\n\n- Challenge ID: `{wf_run['challenge_id']}`\n- Workflow Run: `{wf_run['run_id']}`\n- Status: `{eval_out.get('research_status', 'unsolved')}`\n- Verified Flag Status: `unverified`\n",
                links=[KnowledgeLinkInput(target_type="challenge", target_id=str(wf_run["challenge_id"]), relation="writeup_for")],
            ),
            conn=conn, check_kill_switch=False,
        )
        _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", rec["record_id"])
        return {"writeup_record_id": rec["record_id"], "status": "draft", "deduplicated": False}

    def _exec_research_target_context(self, conn, wf_run: dict, _step: dict, _actor: str) -> dict:
        lid, tid = wf_run.get("lab_id"), wf_run.get("target_id")
        if not lid or not tid:
            raise ValueError("Research workflow requires lab_id and target_id")
        lab = conn.execute("SELECT id, lab_uid, name, environment_type, status FROM labs WHERE id = ?", (lid,)).fetchone()
        if lab is None:
            raise ValueError(f"Lab {lid} not found")
        tgt = conn.execute(
            "SELECT id, lab_id, target_uid, name, software_name, software_version, target_type, host_identifier, port, protocol, environment, status FROM lab_targets WHERE id = ?",
            (tid,),
        ).fetchone()
        if tgt is None or tgt["lab_id"] != lid:
            raise ValueError("Target not found or does not belong to lab")
        scopes = [dict(r) for r in conn.execute(
            "SELECT id, target_id, permitted_actions, prohibited_actions, approval_required, max_requests, requests_used, status, expires_at FROM lab_scope WHERE lab_id = ? ORDER BY id DESC",
            (lid,),
        ).fetchall()]
        conn.execute("UPDATE workflow_runs SET research_status = 'proposed', updated_at = ? WHERE run_id = ?", (format_utc(utc_now()), wf_run["run_id"]))
        return {"lab": dict(lab), "target": dict(tgt), "scopes": scopes}

    def _exec_research_hypothesis_gen(self, conn, wf_run: dict, step: dict, _actor: str) -> dict:
        existing_id = conn.execute(
            "SELECT id FROM research_hypotheses WHERE lab_id = ? AND target_id = ? AND rationale LIKE ? LIMIT 1",
            (wf_run["lab_id"], wf_run["target_id"], f"%{wf_run['run_id']}%"),
        ).fetchone()
        if existing_id is not None:
            return {"hypothesis_id": existing_id["id"], "status": "proposed", "deduplicated": True}
        inp = wf_run.get("input_data") or {}
        cat = inp.get("vulnerability_category") or "Information Disclosure"
        valid_cats = {"RCE", "SSRF", "Arbitrary File Read", "Arbitrary File Upload", "Authentication Bypass", "Authorization Bypass", "Path Traversal", "Information Disclosure", "Other"}
        if cat not in valid_cats:
            cat = "Other"
        title = str(inp.get("hypothesis_title") or f"Review: {wf_run['objective'][:80]}").strip()
        cur = conn.execute(
            "INSERT INTO research_hypotheses (lab_id, target_id, hypothesis_title, vulnerability_category, description, rationale, confidence, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 0.4, 'proposed', ?)",
            (wf_run["lab_id"], wf_run["target_id"], title[:160], cat, f"Atomic hypothesis for {wf_run['run_id']}: {wf_run['objective'][:400]}", f"Workflow {wf_run['run_id']} unverified hypothesis.", format_utc(utc_now())),
        )
        hid = cur.lastrowid
        if not _find_existing_knowledge(conn, record_type="vuln_hypothesis", wf_run_id=wf_run["run_id"], step_id=step["step_id"]):
            rec = self.knowledge_service.create_record(
                KnowledgeCreateRequest(
                    record_type="vuln_hypothesis", title=title[:160], status="proposed", category="web",
                    tags=["hypothesis", "authorized-lab"],
                    metadata={"workflow_run_id": wf_run["run_id"], "workflow_step_id": step["step_id"], "hypothesis_id": hid, "lab_id": wf_run["lab_id"], "target_id": wf_run["target_id"]},
                    body=f"## Hypothesis\n\n{wf_run['objective']}\n\nStatus: `proposed` (unverified).\n",
                    links=[KnowledgeLinkInput(target_type="target", target_id=str(wf_run["target_id"]), relation="targets"), KnowledgeLinkInput(target_type="hypothesis", target_id=str(hid), relation="relates_to")],
                ),
                conn=conn, check_kill_switch=False,
            )
            _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", rec["record_id"])
        return {"hypothesis_id": hid, "category": cat, "status": "proposed", "deduplicated": False}

    def _exec_research_test_plan(self, conn, wf_run: dict, step: dict, _actor: str) -> dict:
        inp = wf_run.get("input_data") or {}
        planned_op = str(inp.get("planned_operation") or "http_header_check").strip().lower()
        existing = _find_existing_knowledge(conn, record_type="vuln_test_plan", wf_run_id=wf_run["run_id"], step_id=step["step_id"])
        if existing:
            _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", existing)
            return {"test_plan_record_id": existing, "planned_operation": planned_op, "deduplicated": True}
        hid = (_get_step_outputs(conn, wf_run["run_id"]).get("generate_hypothesis") or {}).get("hypothesis_id")
        rec = self.knowledge_service.create_record(
            KnowledgeCreateRequest(
                record_type="vuln_test_plan", title=f"Test Plan - {planned_op} ({wf_run['run_id']})",
                status="planned", tags=["test-plan", "authorized-lab"],
                metadata={"workflow_run_id": wf_run["run_id"], "workflow_step_id": step["step_id"], "planned_operation": planned_op, "hypothesis_id": hid, "lab_id": wf_run["lab_id"], "target_id": wf_run["target_id"]},
                body=f"## Bounded Test Plan\n\n- Planned operation: `{planned_op}`\n- Hypothesis ID: `{hid}`\n- Non-destructive verification only, gated by scope and approval.\n",
                links=[KnowledgeLinkInput(target_type="target", target_id=str(wf_run["target_id"]), relation="tests")],
            ),
            conn=conn, check_kill_switch=False,
        )
        _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", rec["record_id"])
        conn.execute("UPDATE workflow_runs SET research_status = 'planned', updated_at = ? WHERE run_id = ?", (format_utc(utc_now()), wf_run["run_id"]))
        return {"test_plan_record_id": rec["record_id"], "planned_operation": planned_op, "deduplicated": False}

    def _exec_research_scope_validate(self, conn, wf_run: dict, _step: dict, _actor: str) -> dict:
        planned_op = (_get_step_outputs(conn, wf_run["run_id"]).get("design_test_plan") or {}).get("planned_operation") or "http_header_check"
        sid = wf_run.get("scope_id")
        if not sid:
            raise ScopeDeniedSignal("No scope_id attached to research workflow", {"allowed": False, "reason_code": "scope_not_found"})
        decision = validate_scope_request(conn, scope_id=sid, target_id=wf_run["target_id"], operation=planned_op, approval_id=None)
        if not decision["allowed"] and decision.get("reason_code") != "approval_required":
            raise ScopeDeniedSignal(decision["message"], decision)
        return {"scope_decision": decision, "planned_operation": planned_op}

    def _exec_research_approval_gate(self, conn, wf_run: dict, step: dict, _actor: str) -> dict:
        planned_op = (_get_step_outputs(conn, wf_run["run_id"]).get("design_test_plan") or {}).get("planned_operation") or "http_header_check"
        decision = validate_scope_request(conn, scope_id=wf_run.get("scope_id"), target_id=wf_run["target_id"], operation=planned_op, approval_id=step.get("approval_id"))
        if decision["allowed"]:
            if decision.get("approval_id"):
                _append_unique(conn, wf_run["run_id"], "approval_refs_json", decision["approval_id"])
            conn.execute("UPDATE workflow_runs SET research_status = 'approved', updated_at = ? WHERE run_id = ?", (format_utc(utc_now()), wf_run["run_id"]))
            return {"approved": True, "approval_id": decision.get("approval_id"), "scope_decision": decision}
        if decision.get("reason_code") in {"approval_required", "approval_not_granted", "approval_expired"}:
            aid = step.get("approval_id")
            if aid is None:
                uid = f"apr-{secrets.token_hex(6)}"
                aid = conn.execute(
                    "INSERT INTO approvals (action_uid, lab_id, target_id, requested_operation, reason, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
                    (uid, wf_run["lab_id"], wf_run["target_id"], planned_op, f"Workflow {wf_run['run_id']} verification gate", format_utc(utc_now())),
                ).lastrowid
                conn.execute("UPDATE workflow_steps SET approval_id = ? WHERE id = ?", (aid, step["id"]))
                _append_unique(conn, wf_run["run_id"], "approval_refs_json", aid)
            raise ApprovalRequiredSignal(decision["message"], approval_id=aid)
        raise ScopeDeniedSignal(decision["message"], decision)

    def _exec_research_verification_request(self, conn, wf_run: dict, step: dict, actor: str) -> dict:
        outputs = _get_step_outputs(conn, wf_run["run_id"])
        planned_op = (outputs.get("design_test_plan") or {}).get("planned_operation") or "http_header_check"
        hid = (outputs.get("generate_hypothesis") or {}).get("hypothesis_id")
        aid = (outputs.get("approval_checkpoint") or {}).get("approval_id")
        idem = f"{wf_run['run_id']}:{step['step_id']}"
        if self.execution_broker is not None and planned_op in {
            "http_header_check", "tls_config_check", "service_version_check",
            "auth_boundary_check", "input_validation_check",
            "controlled_file_access_check", "response_comparison_check",
        }:
            from ..execution.models import ExecutionRequestInput
            inp = wf_run.get("input_data") or {}
            params = inp.get("verification_parameters") if isinstance(inp.get("verification_parameters"), dict) else {}
            res = self.execution_broker.submit_and_optionally_execute(
                conn,
                ExecutionRequestInput(
                    domain="vulnerability_research",
                    operation=planned_op,
                    idempotency_key=idem,
                    workflow_run_id=wf_run["run_id"],
                    workflow_step_id=step["step_id"],
                    lab_id=wf_run["lab_id"],
                    target_id=wf_run["target_id"],
                    scope_id=wf_run["scope_id"],
                    approval_id=aid,
                    hypothesis_id=hid,
                    parameters=params,
                    requesting_agent="vuln_research_coordinator",
                ),
                actor=actor,
            )
            ev_list = res.get("evidence") or []
            for ev in ev_list:
                _append_unique(conn, wf_run["run_id"], "artifact_refs_json", f"evidence:{ev['evidence_id']}")
            ver = res.get("verification") or {}
            return {
                "verification_request_status": "executed",
                "execution_id": res["execution_id"],
                "execution_state": res["state"],
                "verification_status": ver.get("status", "inconclusive"),
                "evidence_ids": [e["evidence_id"] for e in ev_list],
                "planned_operation": planned_op,
                "hypothesis_id": hid,
                "approval_id": aid,
                "idempotency_key": idem,
                "intrusive_execution_performed": False,
            }
        return {
            "verification_request_status": "recorded_awaiting_execution_capability",
            "planned_operation": planned_op,
            "hypothesis_id": hid,
            "approval_id": aid,
            "idempotency_key": idem,
            "intrusive_execution_performed": False,
        }

    def _exec_research_evidence_eval(self, conn, wf_run: dict, _step: dict, _actor: str) -> dict:
        conn.execute("UPDATE workflow_runs SET research_status = 'inconclusive', updated_at = ? WHERE run_id = ?", (format_utc(utc_now()), wf_run["run_id"]))
        return {"finding_validation_status": "inconclusive", "auto_confirmed": False, "note": "No live verification evidence attached; finding remains unconfirmed."}

    def _exec_research_report(self, conn, wf_run: dict, step: dict, _actor: str) -> dict:
        existing = _find_existing_knowledge(conn, record_type="vuln_report", wf_run_id=wf_run["run_id"], step_id=step["step_id"])
        if existing:
            _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", existing)
            return {"report_record_id": existing, "deduplicated": True}
        ev = _get_step_outputs(conn, wf_run["run_id"]).get("evidence_evaluation") or {}
        rec = self.knowledge_service.create_record(
            KnowledgeCreateRequest(
                record_type="vuln_report", title=f"Technical Research Draft - {wf_run['run_id']}",
                status=ev.get("finding_validation_status") or "inconclusive", tags=["research-report", "draft", "authorized-lab"],
                metadata={"workflow_run_id": wf_run["run_id"], "workflow_step_id": step["step_id"], "lab_id": wf_run["lab_id"], "target_id": wf_run["target_id"]},
                body=f"## Technical Research Report (Draft)\n\n- Workflow Run: `{wf_run['run_id']}`\n- Lab / Target: `{wf_run['lab_id']}` / `{wf_run['target_id']}`\n- Validation Status: `{ev.get('finding_validation_status', 'inconclusive')}`\n- Auto-confirmed: `false`\n",
                links=[KnowledgeLinkInput(target_type="target", target_id=str(wf_run["target_id"]), relation="relates_to")],
            ),
            conn=conn, check_kill_switch=False,
        )
        _append_unique(conn, wf_run["run_id"], "knowledge_refs_json", rec["record_id"])
        return {"report_record_id": rec["record_id"], "deduplicated": False}
