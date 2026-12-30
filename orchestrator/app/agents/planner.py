"""Bounded planning and Milestone 2 knowledge-context builder."""

import json
from ..knowledge import KnowledgeService
from .budgets import MAX_CONTEXT_CHARS


def build_agent_context(
    conn,
    *,
    agent_def: dict,
    run: dict,
    knowledge_service: KnowledgeService,
) -> tuple[str, list[str]]:
    """Retrieve bounded knowledge and entity context before reasoning begins.

    Returns `(context_summary, retrieved_record_ids)`.
    """
    sections: list[str] = [
        f"Agent: {agent_def['name']} ({agent_def['agent_id']}, role={agent_def['role']}, domain={agent_def['domain']})",
        f"Objective: {run['objective']}",
    ]
    retrieved_ids: list[str] = []

    if run.get("challenge_id") is not None:
        sections.append(f"Linked challenge_id: {run['challenge_id']}")
        crow = conn.execute(
            "SELECT id, name, category, detected_type, status FROM challenges WHERE id = ?",
            (run["challenge_id"],),
        ).fetchone()
        if crow is not None:
            sections.append(f"Challenge metadata: {json.dumps(dict(crow))}")

    if run.get("lab_id") is not None:
        sections.append(f"Linked lab_id: {run['lab_id']}")
    if run.get("target_id") is not None:
        sections.append(f"Linked target_id: {run['target_id']}")
        trow = conn.execute(
            "SELECT id, name, software_name, software_version, target_type, status FROM lab_targets WHERE id = ?",
            (run["target_id"],),
        ).fetchone()
        if trow is not None:
            sections.append(f"Target metadata: {json.dumps(dict(trow))}")
    if run.get("scope_id") is not None:
        sections.append(f"Linked scope_id: {run['scope_id']}")

    # Retrieve relevant records from Milestone 2 KnowledgeService within allowed types.
    allowed_types = set(agent_def.get("allowed_knowledge_types") or [])
    candidate_records: list[dict] = []
    if run.get("challenge_id") is not None:
        candidate_records.extend(
            knowledge_service.search_records(
                conn=conn, entity_type="challenge", entity_id=str(run["challenge_id"]), limit=5
            )
        )
    if run.get("target_id") is not None:
        candidate_records.extend(
            knowledge_service.search_records(
                conn=conn, entity_type="target", entity_id=str(run["target_id"]), limit=5
            )
        )
    import re as _re
    stopwords = {"the", "and", "for", "with", "from", "that", "this", "into", "using", "about", "check", "test", "analyze", "run"}
    keywords = [
        tok for tok in _re.findall(r"[A-Za-z0-9_-]{3,}", run["objective"])
        if tok.lower() not in stopwords
    ][:6]
    candidate_records.extend(
        knowledge_service.search_records(conn=conn, query=run["objective"][:64], limit=5)
    )
    for kw in keywords:
        candidate_records.extend(
            knowledge_service.search_records(conn=conn, query=kw, limit=5)
        )

    seen: set[str] = set()
    knowledge_lines: list[str] = []
    for rec in candidate_records:
        rid = rec["record_id"]
        if rid in seen or rec["record_type"] not in allowed_types:
            continue
        seen.add(rid)
        retrieved_ids.append(rid)
        knowledge_lines.append(
            f"- {rid} [{rec['record_type']}] {rec['title']} (status={rec['status']})"
        )
        if len(retrieved_ids) >= 10:
            break

    if knowledge_lines:
        sections.append("Retrieved knowledge:\n" + "\n".join(knowledge_lines))
    else:
        sections.append("Retrieved knowledge: none matched")

    summary = "\n".join(sections)
    if len(summary) > MAX_CONTEXT_CHARS:
        summary = summary[: MAX_CONTEXT_CHARS - 24] + "\n...[context truncated]"
    return summary, retrieved_ids
