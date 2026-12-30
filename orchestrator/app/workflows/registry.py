"""Registry and idempotent SQLite seeding for versioned workflow definitions."""

import json
from .ctf_pipeline import CTF_WORKFLOW_TEMPLATES
from .models import WorkflowNotFoundError, validate_workflow_id
from .research_pipeline import RESEARCH_WORKFLOW_TEMPLATES

DEFAULT_WORKFLOWS: list[dict] = [
    *CTF_WORKFLOW_TEMPLATES,
    *RESEARCH_WORKFLOW_TEMPLATES,
]


def _decode_workflow_row(row) -> dict:
    data = dict(row)
    try:
        data["steps"] = json.loads(data.pop("steps_json", "[]"))
    except (TypeError, json.JSONDecodeError):
        data["steps"] = []
    try:
        data["default_budget"] = json.loads(data.pop("default_budget_json", "{}"))
    except (TypeError, json.JSONDecodeError):
        data["default_budget"] = {}
    return data


def seed_default_workflows(conn) -> None:
    for wf in DEFAULT_WORKFLOWS:
        conn.execute(
            """INSERT OR IGNORE INTO workflow_definitions (
                   workflow_id, version, name, domain, description,
                   steps_json, default_budget_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                wf["workflow_id"],
                wf["version"],
                wf["name"],
                wf["domain"],
                wf["description"],
                json.dumps(wf["steps"]),
                json.dumps(wf.get("default_budget", {})),
            ),
        )


def list_workflows(conn, *, domain: str | None = None) -> list[dict]:
    seed_default_workflows(conn)
    if domain:
        rows = conn.execute(
            "SELECT * FROM workflow_definitions WHERE domain = ? ORDER BY workflow_id",
            (domain.strip().lower(),),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM workflow_definitions ORDER BY domain, workflow_id"
        ).fetchall()
    return [_decode_workflow_row(r) for r in rows]


def get_workflow(conn, workflow_id: str) -> dict:
    wid = validate_workflow_id(workflow_id)
    seed_default_workflows(conn)
    row = conn.execute(
        "SELECT * FROM workflow_definitions WHERE workflow_id = ?",
        (wid,),
    ).fetchone()
    if row is None:
        raise WorkflowNotFoundError(f"Workflow definition not found: {wid}")
    return _decode_workflow_row(row)
