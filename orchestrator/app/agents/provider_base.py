"""Provider-independent interface for reasoning adapters."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ToolCallProposal:
    tool_name: str
    arguments: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ProviderRequest:
    agent_id: str
    agent_role: str
    objective: str
    iteration: int
    context_summary: str
    allowed_tools: list[str]
    previous_results: list[dict] = field(default_factory=list)
    model: str | None = None
    max_tokens: int = 1024
    timeout_seconds: int = 30


@dataclass(frozen=True)
class ProviderResponse:
    provider_name: str
    model_name: str
    decision: str  # "continue" | "complete" | "request_approval" | "fail"
    reasoning_summary: str
    tool_calls: list[ToolCallProposal] = field(default_factory=list)
    final_output: dict | None = None
    tokens_in: int = 0
    tokens_out: int = 0
    duration_ms: int = 0


class LLMProvider(ABC):
    name: str
    default_model: str

    @abstractmethod
    def step(self, request: ProviderRequest) -> ProviderResponse:
        """Execute one bounded reasoning step and return a structured decision."""
