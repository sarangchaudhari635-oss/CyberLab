"""Single bounded iteration executor (provider step + authorized tool dispatch)."""

import json
from ..database import format_utc, utc_now
from ..knowledge import KnowledgeService
from .budgets import DEFAULT_PROVIDER_TIMEOUT_SECONDS
from .provider_base import LLMProvider, ProviderRequest, ProviderResponse
from .tool_registry import execute_tool


def execute_iteration(
    conn,
    *,
    provider: LLMProvider,
    agent_def: dict,
    run: dict,
    iteration_number: int,
    context_summary: str,
    previous_results: list[dict],
    knowledge_service: KnowledgeService,
) -> tuple[ProviderResponse, list[dict]]:
    """Run one provider reasoning step and execute any allowlisted proposed tools."""
    remaining_tokens = max(64, int(run["max_tokens"]) - int(run["tokens_used"]))
    request = ProviderRequest(
        agent_id=agent_def["agent_id"],
        agent_role=agent_def["role"],
        objective=run["objective"],
        iteration=iteration_number,
        context_summary=context_summary,
        allowed_tools=list(agent_def.get("allowed_tools") or []),
        previous_results=previous_results[-5:],
        model=run.get("model_name"),
        max_tokens=min(1024, remaining_tokens),
        timeout_seconds=min(DEFAULT_PROVIDER_TIMEOUT_SECONDS, int(run["max_duration_seconds"])),
    )

    response = provider.step(request)

    tool_outcomes: list[dict] = []
    for proposal in response.tool_calls[:5]:
        outcome = execute_tool(
            conn,
            agent_def=agent_def,
            run=run,
            iteration=iteration_number,
            tool_name=proposal.tool_name,
            arguments=proposal.arguments,
            knowledge_service=knowledge_service,
        )
        tool_outcomes.append(outcome)

    now_str = format_utc(utc_now())
    conn.execute(
        """INSERT INTO agent_iterations (
               run_id, iteration_number, state, provider_name, model_name,
               prompt_summary, response_json, decision, tokens_in, tokens_out,
               duration_ms, error, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            run["run_id"],
            iteration_number,
            response.decision,
            response.provider_name,
            response.model_name,
            f"iter={iteration_number} ctx_len={len(context_summary)}",
            json.dumps(
                {
                    "reasoning_summary": response.reasoning_summary[:1000],
                    "decision": response.decision,
                    "tool_calls": [
                        {"tool_name": p.tool_name, "arguments": p.arguments}
                        for p in response.tool_calls
                    ],
                    "final_output": response.final_output,
                },
                sort_keys=True,
            )[:8000],
            response.decision,
            response.tokens_in,
            response.tokens_out,
            response.duration_ms,
            None,
            now_str,
        ),
    )
    return response, tool_outcomes
