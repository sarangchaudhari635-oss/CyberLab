"""Registry of specialized CTF and Vulnerability Research agents.

Agent definitions declare intended capabilities only; actual tool, scope, and
approval permissions are enforced deterministically by `tool_registry.py` and
`scope_engine.py`.
"""

import json
from .models import AgentNotFoundError, validate_agent_id

_CTF_BASE_KNOWLEDGE = ["ctf_challenge", "ctf_technique", "ctf_writeup", "ctf_finding", "knowledge_note"]
_VULN_BASE_KNOWLEDGE = ["vuln_product", "vuln_target", "vuln_hypothesis", "vuln_test_plan", "vuln_finding", "vuln_report", "knowledge_note"]

DEFAULT_AGENTS: list[dict] = [
    # --- CTF Agents (8) ---
    {
        "agent_id": "ctf_coordinator",
        "name": "CTF Coordinator",
        "role": "coordinator",
        "domain": "ctf",
        "description": "Coordinates bounded CTF challenge triage, knowledge retrieval, analysis selection, and evaluation.",
        "supported_categories": ["crypto", "reverse", "forensics", "web", "general"],
        "allowed_knowledge_types": _CTF_BASE_KNOWLEDGE,
        "allowed_tools": ["inspect_challenge", "list_challenge_files", "queue_static_analysis", "search_artifacts", "search_knowledge", "get_related_knowledge", "save_analysis_note"],
        "max_iterations": 10, "max_duration_seconds": 600, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "ctf_crypto_analyst",
        "name": "Cryptography Analyst",
        "role": "crypto_analyst",
        "domain": "ctf",
        "description": "Analyzes cryptographic CTF challenges using metadata, static inspection, and historical techniques.",
        "supported_categories": ["crypto"],
        "allowed_knowledge_types": _CTF_BASE_KNOWLEDGE,
        "allowed_tools": ["inspect_challenge", "list_challenge_files", "queue_static_analysis", "search_artifacts", "search_knowledge", "get_related_knowledge", "save_analysis_note"],
        "max_iterations": 8, "max_duration_seconds": 480, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "ctf_reverse_analyst",
        "name": "Reverse Engineering Analyst",
        "role": "reverse_analyst",
        "domain": "ctf",
        "description": "Performs static binary metadata analysis without executing untrusted challenge binaries.",
        "supported_categories": ["reverse"],
        "allowed_knowledge_types": _CTF_BASE_KNOWLEDGE,
        "allowed_tools": ["inspect_challenge", "list_challenge_files", "queue_static_analysis", "search_artifacts", "search_knowledge", "get_related_knowledge", "save_analysis_note"],
        "max_iterations": 8, "max_duration_seconds": 480, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "ctf_forensics_analyst",
        "name": "Digital Forensics Analyst",
        "role": "forensics_analyst",
        "domain": "ctf",
        "description": "Inspects images, metadata, archives, strings, and forensic artifacts safely.",
        "supported_categories": ["forensics"],
        "allowed_knowledge_types": _CTF_BASE_KNOWLEDGE,
        "allowed_tools": ["inspect_challenge", "list_challenge_files", "queue_static_analysis", "search_artifacts", "search_knowledge", "get_related_knowledge", "save_analysis_note"],
        "max_iterations": 8, "max_duration_seconds": 480, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "ctf_web_analyst",
        "name": "Web Security Analyst",
        "role": "web_analyst",
        "domain": "ctf",
        "description": "Reviews static web challenge artifacts, source metadata, and known CTF web patterns.",
        "supported_categories": ["web"],
        "allowed_knowledge_types": _CTF_BASE_KNOWLEDGE,
        "allowed_tools": ["inspect_challenge", "list_challenge_files", "queue_static_analysis", "search_artifacts", "search_knowledge", "get_related_knowledge", "save_analysis_note"],
        "max_iterations": 8, "max_duration_seconds": 480, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "ctf_network_analyst",
        "name": "Network Analysis Analyst",
        "role": "network_analyst",
        "domain": "ctf",
        "description": "Inspects static capture metadata and artifacts without unrestricted network access.",
        "supported_categories": ["forensics", "general"],
        "allowed_knowledge_types": _CTF_BASE_KNOWLEDGE,
        "allowed_tools": ["inspect_challenge", "list_challenge_files", "queue_static_analysis", "search_artifacts", "search_knowledge", "get_related_knowledge", "save_analysis_note"],
        "max_iterations": 8, "max_duration_seconds": 480, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "ctf_general_analyst",
        "name": "General Challenge Analyst",
        "role": "general_analyst",
        "domain": "ctf",
        "description": "Handles multi-category or unclassified CTF challenges via safe static inspection.",
        "supported_categories": ["general", "crypto", "reverse", "forensics", "web"],
        "allowed_knowledge_types": _CTF_BASE_KNOWLEDGE,
        "allowed_tools": ["inspect_challenge", "list_challenge_files", "queue_static_analysis", "search_artifacts", "search_knowledge", "get_related_knowledge", "save_analysis_note"],
        "max_iterations": 8, "max_duration_seconds": 480, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "ctf_writeup_generator",
        "name": "Writeup Generator",
        "role": "writeup_generator",
        "domain": "ctf",
        "description": "Compiles evidence-backed CTF writeups into the AI Ecosystem vault.",
        "supported_categories": ["general", "crypto", "reverse", "forensics", "web"],
        "allowed_knowledge_types": _CTF_BASE_KNOWLEDGE,
        "allowed_tools": ["inspect_challenge", "search_artifacts", "search_knowledge", "get_related_knowledge", "save_analysis_note"],
        "max_iterations": 4, "max_duration_seconds": 240, "max_tokens": 12000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    # --- Vulnerability Research Agents (7) ---
    {
        "agent_id": "vuln_research_coordinator",
        "name": "Research Coordinator",
        "role": "research_coordinator",
        "domain": "vulnerability_research",
        "description": "Coordinates authorized lab research strictly inside registered scope and approval gates.",
        "supported_categories": ["web", "general", "reverse"],
        "allowed_knowledge_types": _VULN_BASE_KNOWLEDGE,
        "allowed_tools": ["get_target_info", "get_lab_scope", "validate_scope", "list_hypotheses", "request_approval", "search_knowledge", "get_related_knowledge", "save_evidence_ref", "save_research_note"],
        "max_iterations": 10, "max_duration_seconds": 600, "max_tokens": 16000,
        "required_approval_level": "scope_dependent",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "vuln_fingerprint_analyst",
        "name": "Product Fingerprinting Analyst",
        "role": "fingerprint_analyst",
        "domain": "vulnerability_research",
        "description": "Reviews registered product/version inventory and prior product research notes.",
        "supported_categories": ["web", "general"],
        "allowed_knowledge_types": _VULN_BASE_KNOWLEDGE,
        "allowed_tools": ["get_target_info", "get_lab_scope", "search_knowledge", "get_related_knowledge", "save_research_note"],
        "max_iterations": 6, "max_duration_seconds": 360, "max_tokens": 12000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "vuln_hypothesis_analyst",
        "name": "Vulnerability Hypothesis Analyst",
        "role": "hypothesis_analyst",
        "domain": "vulnerability_research",
        "description": "Formulates atomic, unverified vulnerability hypotheses grounded in observed metadata.",
        "supported_categories": ["web", "general", "reverse"],
        "allowed_knowledge_types": _VULN_BASE_KNOWLEDGE,
        "allowed_tools": ["get_target_info", "get_lab_scope", "list_hypotheses", "search_knowledge", "get_related_knowledge", "save_research_note"],
        "max_iterations": 6, "max_duration_seconds": 360, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "vuln_test_plan_designer",
        "name": "Test Plan Designer",
        "role": "test_plan_designer",
        "domain": "vulnerability_research",
        "description": "Designs bounded verification plans, validates scope, and submits approval requests.",
        "supported_categories": ["web", "general", "reverse"],
        "allowed_knowledge_types": _VULN_BASE_KNOWLEDGE,
        "allowed_tools": ["get_target_info", "get_lab_scope", "validate_scope", "list_hypotheses", "request_approval", "search_knowledge", "save_research_note"],
        "max_iterations": 6, "max_duration_seconds": 360, "max_tokens": 16000,
        "required_approval_level": "operator",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "vuln_evidence_analyst",
        "name": "Evidence Analyst",
        "role": "evidence_analyst",
        "domain": "vulnerability_research",
        "description": "Evaluates collected artifacts and records validated evidence references.",
        "supported_categories": ["web", "general", "reverse", "forensics"],
        "allowed_knowledge_types": _VULN_BASE_KNOWLEDGE,
        "allowed_tools": ["get_target_info", "list_hypotheses", "search_knowledge", "get_related_knowledge", "save_evidence_ref", "save_research_note"],
        "max_iterations": 6, "max_duration_seconds": 360, "max_tokens": 12000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "vuln_finding_validator",
        "name": "Finding Validator",
        "role": "finding_validator",
        "domain": "vulnerability_research",
        "description": "Reviews whether objective evidence supports a research finding without auto-confirming hypotheses.",
        "supported_categories": ["web", "general", "reverse"],
        "allowed_knowledge_types": _VULN_BASE_KNOWLEDGE,
        "allowed_tools": ["get_target_info", "list_hypotheses", "validate_scope", "search_knowledge", "get_related_knowledge", "save_evidence_ref", "save_research_note"],
        "max_iterations": 5, "max_duration_seconds": 300, "max_tokens": 12000,
        "required_approval_level": "operator",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
    {
        "agent_id": "vuln_report_generator",
        "name": "Technical Report Generator",
        "role": "report_generator",
        "domain": "vulnerability_research",
        "description": "Drafts reproducible technical reports grounded in stored evidence references.",
        "supported_categories": ["web", "general", "reverse"],
        "allowed_knowledge_types": _VULN_BASE_KNOWLEDGE,
        "allowed_tools": ["get_target_info", "list_hypotheses", "search_knowledge", "get_related_knowledge", "save_research_note"],
        "max_iterations": 4, "max_duration_seconds": 240, "max_tokens": 16000,
        "required_approval_level": "none",
        "provider_config": {"default_provider": "mock", "default_model": "mock-deterministic-v1"},
    },
]


def _decode_agent_row(row) -> dict:
    data = dict(row)
    for col, key in (
        ("supported_categories_json", "supported_categories"),
        ("allowed_knowledge_types_json", "allowed_knowledge_types"),
        ("allowed_tools_json", "allowed_tools"),
        ("provider_config_json", "provider_config"),
    ):
        raw = data.pop(col, "[]")
        try:
            data[key] = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            data[key] = {} if key == "provider_config" else []
    return data


def seed_default_agents(conn) -> None:
    """Idempotently populate `agent_definitions` with the 15 specialized roles."""
    for agent in DEFAULT_AGENTS:
        conn.execute(
            """INSERT OR IGNORE INTO agent_definitions (
                   agent_id, name, role, domain, description,
                   supported_categories_json, allowed_knowledge_types_json,
                   allowed_tools_json, max_iterations, max_duration_seconds,
                   max_tokens, required_approval_level, provider_config_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                agent["agent_id"],
                agent["name"],
                agent["role"],
                agent["domain"],
                agent["description"],
                json.dumps(agent["supported_categories"]),
                json.dumps(agent["allowed_knowledge_types"]),
                json.dumps(agent["allowed_tools"]),
                agent["max_iterations"],
                agent["max_duration_seconds"],
                agent["max_tokens"],
                agent["required_approval_level"],
                json.dumps(agent["provider_config"]),
            ),
        )


def list_agents(conn, *, domain: str | None = None) -> list[dict]:
    seed_default_agents(conn)
    if domain:
        rows = conn.execute(
            "SELECT * FROM agent_definitions WHERE domain = ? ORDER BY agent_id",
            (domain.strip().lower(),),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM agent_definitions ORDER BY domain, agent_id").fetchall()
    return [_decode_agent_row(r) for r in rows]


def get_agent(conn, agent_id: str) -> dict:
    aid = validate_agent_id(agent_id)
    seed_default_agents(conn)
    row = conn.execute(
        "SELECT * FROM agent_definitions WHERE agent_id = ?",
        (aid,),
    ).fetchone()
    if row is None:
        raise AgentNotFoundError(f"Agent not found: {aid}")
    return _decode_agent_row(row)
