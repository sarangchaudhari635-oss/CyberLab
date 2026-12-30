"""Explicit allowlisted tool registry with deterministic authorization and audit logging.

No tool in this registry may execute arbitrary shell commands, access the Docker
socket, choose arbitrary containers, bypass scope validation, or read arbitrary
host filesystem paths.
"""

import json
import secrets
import time

from ...scope_engine import validate_scope_request
from ..database import format_utc, utc_now
from ..knowledge import KnowledgeService
from ..knowledge.models import KnowledgeCreateRequest, KnowledgeLinkInput
from .budgets import MAX_TOOL_OUTPUT_CHARS
from .models import AgentAuthorizationError

ALLOWED_ANALYSIS_OPS = {
    "challenge_basic_inspection",
    "challenge_string_extraction",
    "challenge_image_analysis",
    "challenge_binary_analysis",
    "challenge_archive_inspection",
}


def _bound_json(value: dict) -> str:
    text = json.dumps(value, sort_keys=True)
    if len(text) <= MAX_TOOL_OUTPUT_CHARS:
        return text
    return json.dumps(
        {"truncated": True, "preview": text[: MAX_TOOL_OUTPUT_CHARS - 64]}
    )


def _record_tool_call(
    conn,
    *,
    run_id: str,
    iteration: int,
    tool_name: str,
    arguments: dict,
    authorized: bool,
    status: str,
    output: dict | None,
    error: str | None,
    duration_ms: int,
) -> dict:
    now_str = format_utc(utc_now())
    out_text = _bound_json(output) if output is not None else None
    cursor = conn.execute(
        """INSERT INTO agent_tool_calls (
               run_id, iteration_number, tool_name, input_json, output_json,
               authorized, status, error, duration_ms, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            run_id,
            iteration,
            tool_name[:64],
            json.dumps(arguments, sort_keys=True)[:2000],
            out_text,
            1 if authorized else 0,
            status,
            error[:500] if error else None,
            duration_ms,
            now_str,
        ),
    )
    return {
        "id": cursor.lastrowid,
        "tool_name": tool_name,
        "authorized": authorized,
        "status": status,
        "output": output,
        "error": error,
        "duration_ms": duration_ms,
    }


def execute_tool(
    conn,
    *,
    agent_def: dict,
    run: dict,
    iteration: int,
    tool_name: str,
    arguments: dict,
    knowledge_service: KnowledgeService,
) -> dict:
    """Authorize and execute a single allowlisted tool call inside the DB transaction."""
    start = time.monotonic()
    run_id = run["run_id"]
    args = arguments if isinstance(arguments, dict) else {}
    allowed_tools = set(agent_def.get("allowed_tools") or [])

    # 1. Deterministic agent-role allowlist check.
    if tool_name not in allowed_tools or tool_name not in TOOL_HANDLERS:
        return _record_tool_call(
            conn,
            run_id=run_id,
            iteration=iteration,
            tool_name=tool_name,
            arguments=args,
            authorized=False,
            status="denied",
            output=None,
            error=f"Tool '{tool_name}' is not allowlisted for agent '{agent_def['agent_id']}'",
            duration_ms=max(0, int((time.monotonic() - start) * 1000)),
        )

    handler = TOOL_HANDLERS[tool_name]
    try:
        output = handler(conn, agent_def, run, args, knowledge_service)
    except AgentAuthorizationError as exc:
        return _record_tool_call(
            conn,
            run_id=run_id,
            iteration=iteration,
            tool_name=tool_name,
            arguments=args,
            authorized=False,
            status="denied",
            output=None,
            error=str(exc),
            duration_ms=max(0, int((time.monotonic() - start) * 1000)),
        )
    except Exception as exc:
        return _record_tool_call(
            conn,
            run_id=run_id,
            iteration=iteration,
            tool_name=tool_name,
            arguments=args,
            authorized=True,
            status="failed",
            output=None,
            error=f"{type(exc).__name__}: {exc}",
            duration_ms=max(0, int((time.monotonic() - start) * 1000)),
        )

    return _record_tool_call(
        conn,
        run_id=run_id,
        iteration=iteration,
        tool_name=tool_name,
        arguments=args,
        authorized=True,
        status="completed",
        output=output,
        error=None,
        duration_ms=max(0, int((time.monotonic() - start) * 1000)),
    )


# --- CTF Tools ---

def _tool_inspect_challenge(conn, _agent, run, args, _ks) -> dict:
    cid = args.get("challenge_id") or run.get("challenge_id")
    if not isinstance(cid, int):
        raise ValueError("challenge_id is required")
    row = conn.execute(
        """SELECT id, challenge_uid, name, original_filename, sha256,
                  file_size, detected_type, category, status, workspace_path
           FROM challenges WHERE id = ?""",
        (cid,),
    ).fetchone()
    if row is None:
        raise ValueError(f"Challenge {cid} not found")
    return dict(row)


def _tool_list_challenge_files(conn, _agent, run, args, _ks) -> dict:
    cid = args.get("challenge_id") or run.get("challenge_id")
    if not isinstance(cid, int):
        raise ValueError("challenge_id is required")
    rows = conn.execute(
        """SELECT id, relative_path, sha256, file_size, detected_type
           FROM challenge_files WHERE challenge_id = ? ORDER BY id""",
        (cid,),
    ).fetchall()
    return {"challenge_id": cid, "files": [dict(r) for r in rows]}


def _tool_queue_static_analysis(conn, _agent, run, args, _ks) -> dict:
    cid = args.get("challenge_id") or run.get("challenge_id")
    op = str(args.get("operation") or "").strip()
    rel = str(args.get("relative_path") or "").strip()
    if not isinstance(cid, int):
        raise ValueError("challenge_id is required")
    if op not in ALLOWED_ANALYSIS_OPS:
        raise AgentAuthorizationError(f"Analysis operation '{op}' is not allowlisted")
    if not rel or ".." in rel.split("/") or rel.startswith("/") or "\\" in rel:
        raise ValueError("Invalid target relative_path")
    frow = conn.execute(
        "SELECT id FROM challenge_files WHERE challenge_id = ? AND relative_path = ?",
        (cid, rel),
    ).fetchone()
    if frow is None:
        raise ValueError("File does not belong to this challenge")
    crow = conn.execute("SELECT category, status FROM challenges WHERE id = ?", (cid,)).fetchone()
    if crow is None or crow["status"] == "rejected":
        raise AgentAuthorizationError("Challenge is missing or rejected")
    now_str = format_utc(utc_now())
    tcur = conn.execute(
        """INSERT INTO tasks (name, category, operation, challenge_id, target_relative_path)
           VALUES (?, ?, ?, ?, ?)""",
        (f"{op}: {rel}"[:120], crow["category"] or "general", op, cid, rel),
    )
    tid = tcur.lastrowid
    acur = conn.execute(
        """INSERT INTO analysis_runs (challenge_id, task_id, operation, target_relative_path, status, created_at)
           VALUES (?, ?, ?, ?, 'queued', ?)""",
        (cid, tid, op, rel, now_str),
    )
    return {"task_id": tid, "analysis_id": acur.lastrowid, "operation": op, "status": "queued"}


def _tool_search_artifacts(conn, _agent, run, args, _ks) -> dict:
    cid = args.get("challenge_id") or run.get("challenge_id")
    if not isinstance(cid, int):
        raise ValueError("challenge_id is required")
    rows = conn.execute(
        """SELECT aa.id, aa.analysis_id, aa.artifact_type, aa.relative_path, aa.sha256, aa.file_size
           FROM analysis_artifacts aa
           JOIN analysis_runs ar ON ar.id = aa.analysis_id
           WHERE ar.challenge_id = ?
           ORDER BY aa.id DESC LIMIT 20""",
        (cid,),
    ).fetchall()
    return {"challenge_id": cid, "artifacts": [dict(r) for r in rows]}


# --- Vulnerability Research Tools ---

def _tool_get_target_info(conn, _agent, run, args, _ks) -> dict:
    tid = args.get("target_id") or run.get("target_id")
    if not isinstance(tid, int):
        raise ValueError("target_id is required")
    row = conn.execute(
        """SELECT id, lab_id, target_uid, name, software_name, software_version,
                  target_type, host_identifier, port, protocol, environment, status
           FROM lab_targets WHERE id = ?""",
        (tid,),
    ).fetchone()
    if row is None:
        raise ValueError(f"Target {tid} not found")
    return dict(row)


def _tool_get_lab_scope(conn, _agent, run, args, _ks) -> dict:
    lid = args.get("lab_id") or run.get("lab_id")
    if not isinstance(lid, int):
        raise ValueError("lab_id is required")
    rows = conn.execute(
        "SELECT id, lab_id, target_id, permitted_actions, prohibited_actions, approval_required, max_requests, requests_used, status, expires_at FROM lab_scope WHERE lab_id = ? ORDER BY id DESC",
        (lid,),
    ).fetchall()
    return {"lab_id": lid, "scopes": [dict(r) for r in rows]}


def _tool_validate_scope(conn, _agent, run, args, _ks) -> dict:
    sid = args.get("scope_id") or run.get("scope_id")
    tid = args.get("target_id") or run.get("target_id")
    op = str(args.get("operation") or "").strip()
    if not isinstance(sid, int) or not isinstance(tid, int) or not op:
        raise ValueError("scope_id, target_id, and operation are required")
    return validate_scope_request(
        conn,
        scope_id=sid,
        target_id=tid,
        operation=op,
        approval_id=args.get("approval_id") or run.get("approval_id"),
    )


def _tool_list_hypotheses(conn, _agent, run, args, _ks) -> dict:
    tid = args.get("target_id") or run.get("target_id")
    if not isinstance(tid, int):
        raise ValueError("target_id is required")
    rows = conn.execute(
        """SELECT id, lab_id, target_id, hypothesis_title, vulnerability_category,
                  confidence, status, created_at
           FROM research_hypotheses WHERE target_id = ? ORDER BY id DESC LIMIT 25""",
        (tid,),
    ).fetchall()
    return {"target_id": tid, "hypotheses": [dict(r) for r in rows]}


def _tool_request_approval(conn, _agent, run, args, _ks) -> dict:
    lid = args.get("lab_id") or run.get("lab_id")
    tid = args.get("target_id") or run.get("target_id")
    op = str(args.get("requested_operation") or "").strip().lower()
    reason = str(args.get("reason") or f"Requested by agent run {run['run_id']}").strip()[:500]
    if not isinstance(lid, int) or not isinstance(tid, int) or not op:
        raise ValueError("lab_id, target_id, and requested_operation are required")
    now_str = format_utc(utc_now())
    uid = f"apr-{secrets.token_hex(6)}"
    cur = conn.execute(
        """INSERT INTO approvals (action_uid, lab_id, target_id, requested_operation, reason, status, created_at)
           VALUES (?, ?, ?, ?, ?, 'pending', ?)""",
        (uid, lid, tid, op, reason, now_str),
    )
    return {"approval_id": cur.lastrowid, "action_uid": uid, "status": "pending"}


def _tool_save_evidence_ref(conn, _agent, run, args, ks: KnowledgeService) -> dict:
    ref = str(args.get("evidence_reference") or "").strip()
    title = str(args.get("title") or f"Evidence note ({run['run_id']})").strip()[:160]
    if not ref or ".." in ref.split("/") or ref.startswith("/") or "\\" in ref:
        raise ValueError("Invalid evidence_reference")
    links = [KnowledgeLinkInput(target_type="task", target_id=str(run["task_id"]), relation="evidence_for")] if run.get("task_id") else []
    if run.get("target_id"):
        links.append(KnowledgeLinkInput(target_type="target", target_id=str(run["target_id"]), relation="evidence_for"))
    rec = ks.create_record(
        KnowledgeCreateRequest(
            record_type="knowledge_note",
            title=title,
            tags=["evidence", "agent-generated"],
            metadata={"evidence_references": [ref], "run_id": run["run_id"]},
            body=f"Evidence reference recorded by `{run['agent_id']}`: `{ref}`\n",
            links=links,
        ),
        conn=conn,
        check_kill_switch=True,
    )
    return {"record_id": rec["record_id"], "evidence_reference": ref}


# --- Shared Knowledge Tools ---

def _tool_search_knowledge(conn, agent, _run, args, ks: KnowledgeService) -> dict:
    req_type = args.get("record_type")
    if req_type and req_type not in set(agent.get("allowed_knowledge_types") or []):
        raise AgentAuthorizationError(
            f"Knowledge type '{req_type}' is not allowed for agent '{agent['agent_id']}'"
        )
    records = ks.search_records(
        conn=conn,
        query=str(args.get("query") or "")[:120] or None,
        record_type=req_type,
        category=args.get("category"),
        tag=args.get("tag"),
        limit=10,
    )
    return {
        "count": len(records),
        "records": [
            {"record_id": r["record_id"], "record_type": r["record_type"], "title": r["title"], "status": r["status"]}
            for r in records
        ],
    }


def _tool_get_related_knowledge(conn, _agent, _run, args, ks: KnowledgeService) -> dict:
    rid = str(args.get("record_id") or "").strip()
    related = ks.get_related(rid, limit=10, conn=conn)
    return {
        "record_id": rid,
        "related": [
            {"record_id": r["record_id"], "title": r["title"], "reasons": r.get("relation_reasons", [])}
            for r in related
        ],
    }


def _save_note(conn, agent, run, args, ks: KnowledgeService, *, default_type: str) -> dict:
    rtype = str(args.get("record_type") or default_type).strip().lower()
    if rtype not in set(agent.get("allowed_knowledge_types") or []):
        raise AgentAuthorizationError(
            f"Agent '{agent['agent_id']}' cannot create knowledge type '{rtype}'"
        )
    # Never allow agents to directly confirm findings or mark hypotheses confirmed.
    requested_status = str(args.get("status") or "proposed").strip().lower()
    if requested_status in {"confirmed", "verified"}:
        requested_status = "proposed"
    rec = ks.create_record(
        KnowledgeCreateRequest(
            record_type=rtype,
            title=str(args.get("title") or f"Note from {run['run_id']}")[:160],
            status=requested_status,
            tags=["agent-generated"],
            metadata={"run_id": run["run_id"], "agent_id": run["agent_id"]},
            body=str(args.get("body") or "")[:8000],
        ),
        conn=conn,
        check_kill_switch=True,
    )
    return {"record_id": rec["record_id"], "record_type": rec["record_type"], "status": rec["status"]}


TOOL_HANDLERS = {
    "inspect_challenge": _tool_inspect_challenge,
    "list_challenge_files": _tool_list_challenge_files,
    "queue_static_analysis": _tool_queue_static_analysis,
    "search_artifacts": _tool_search_artifacts,
    "get_target_info": _tool_get_target_info,
    "get_lab_scope": _tool_get_lab_scope,
    "validate_scope": _tool_validate_scope,
    "list_hypotheses": _tool_list_hypotheses,
    "request_approval": _tool_request_approval,
    "save_evidence_ref": _tool_save_evidence_ref,
    "search_knowledge": _tool_search_knowledge,
    "get_related_knowledge": _tool_get_related_knowledge,
    "save_analysis_note": lambda c, a, r, args, ks: _save_note(c, a, r, args, ks, default_type="ctf_challenge"),
    "save_research_note": lambda c, a, r, args, ks: _save_note(c, a, r, args, ks, default_type="vuln_hypothesis"),
}
