"""Deterministic mock provider for offline testing and workflow verification."""

import time
from .provider_base import LLMProvider, ProviderRequest, ProviderResponse, ToolCallProposal


class MockProvider(LLMProvider):
    """Produces deterministic structured decisions without network calls or cost."""

    name = "mock"
    default_model = "mock-deterministic-v1"

    def __init__(self, scripted_steps: list[ProviderResponse] | None = None):
        self._scripted = list(scripted_steps) if scripted_steps else None
        self._call_index = 0

    def step(self, request: ProviderRequest) -> ProviderResponse:
        start = time.monotonic()
        if self._scripted is not None:
            if self._call_index < len(self._scripted):
                resp = self._scripted[self._call_index]
                self._call_index += 1
                return resp
            return ProviderResponse(
                provider_name=self.name,
                model_name=request.model or self.default_model,
                decision="complete",
                reasoning_summary="Scripted steps exhausted; completing bounded run.",
                final_output={"status": "completed", "note": "All scripted steps finished."},
                tokens_in=20,
                tokens_out=15,
                duration_ms=max(0, int((time.monotonic() - start) * 1000)),
            )

        # Default deterministic workflow behavior:
        # Iteration 1: retrieve relevant knowledge (and target/challenge info if allowed).
        # Iteration 2: complete with structured, non-overclaimed summary.
        if request.iteration == 1:
            proposals: list[ToolCallProposal] = []
            if "search_knowledge" in request.allowed_tools:
                proposals.append(
                    ToolCallProposal(
                        tool_name="search_knowledge",
                        arguments={"query": request.objective[:64]},
                    )
                )
            if "inspect_challenge" in request.allowed_tools and "challenge_id" in request.context_summary:
                proposals.append(ToolCallProposal(tool_name="inspect_challenge", arguments={}))
            if "get_target_info" in request.allowed_tools and "target_id" in request.context_summary:
                proposals.append(ToolCallProposal(tool_name="get_target_info", arguments={}))
            return ProviderResponse(
                provider_name=self.name,
                model_name=request.model or self.default_model,
                decision="continue",
                reasoning_summary="Gathering baseline knowledge and entity metadata.",
                tool_calls=proposals,
                tokens_in=max(10, len(request.context_summary) // 4),
                tokens_out=32,
                duration_ms=max(0, int((time.monotonic() - start) * 1000)),
            )

        return ProviderResponse(
            provider_name=self.name,
            model_name=request.model or self.default_model,
            decision="complete",
            reasoning_summary="Completed bounded mock analysis without auto-confirming findings or flags.",
            final_output={
                "summary": f"Bounded mock run completed for objective: {request.objective[:160]}",
                "agent_role": request.agent_role,
                "iterations_completed": request.iteration,
                "evidence_verified": False,
                "tool_results_count": len(request.previous_results),
            },
            tokens_in=max(15, len(request.context_summary) // 4),
            tokens_out=48,
            duration_ms=max(0, int((time.monotonic() - start) * 1000)),
        )
