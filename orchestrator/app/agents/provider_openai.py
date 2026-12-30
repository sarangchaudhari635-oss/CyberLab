"""Official OpenAI REST API adapter using Python stdlib (zero new dependencies).

Reads credentials strictly from environment variables (`OPENAI_API_KEY`,
`OPENAI_MODEL`, `OPENAI_API_BASE`). Never hardcodes or logs API keys.
"""

import json
import os
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .models import ProviderError
from .provider_base import LLMProvider, ProviderRequest, ProviderResponse, ToolCallProposal

DEFAULT_OPENAI_BASE = "https://api.openai.com/v1"
DEFAULT_OPENAI_MODEL = "gpt-4.1-mini"


class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        api_base: str | None = None,
    ):
        self._api_key = (api_key if api_key is not None else os.getenv("OPENAI_API_KEY") or "").strip()
        self.default_model = (model or os.getenv("OPENAI_MODEL") or DEFAULT_OPENAI_MODEL).strip()
        self.api_base = (api_base or os.getenv("OPENAI_API_BASE") or DEFAULT_OPENAI_BASE).rstrip("/")

    def step(self, request: ProviderRequest) -> ProviderResponse:
        if not self._api_key:
            raise ProviderError("OPENAI_API_KEY is not configured; use provider='mock' for offline runs")

        model_name = (request.model or self.default_model).strip()
        system_prompt = (
            "You are a bounded cybersecurity research agent. Respond ONLY with a JSON object "
            "containing keys: decision ('continue'|'complete'|'request_approval'|'fail'), "
            "reasoning_summary (string), tool_calls (list of {tool_name, arguments}), and "
            "final_output (object or null). Never claim a vulnerability is confirmed or a flag "
            "is verified without explicit evidence. Allowed tools: "
            + ", ".join(request.allowed_tools)
        )
        user_payload = {
            "agent_role": request.agent_role,
            "objective": request.objective,
            "iteration": request.iteration,
            "context": request.context_summary[:8000],
            "previous_results": request.previous_results[-5:],
        }

        body = json.dumps(
            {
                "model": model_name,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(user_payload)},
                ],
                "response_format": {"type": "json_object"},
                "max_tokens": min(max(64, request.max_tokens), 4096),
                "temperature": 0.1,
            }
        ).encode("utf-8")

        http_req = Request(
            f"{self.api_base}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._api_key}",
            },
            method="POST",
        )

        start = time.monotonic()
        try:
            with urlopen(http_req, timeout=max(5, request.timeout_seconds)) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            raise ProviderError(f"OpenAI API returned HTTP {exc.code}") from exc
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise ProviderError(f"OpenAI API request failed: {type(exc).__name__}") from exc

        duration_ms = max(0, int((time.monotonic() - start) * 1000))
        usage = raw.get("usage") or {}
        tokens_in = int(usage.get("prompt_tokens") or 0)
        tokens_out = int(usage.get("completion_tokens") or 0)

        try:
            content = raw["choices"][0]["message"]["content"]
            parsed = json.loads(content)
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            raise ProviderError("OpenAI response did not contain valid structured JSON") from exc

        decision = str(parsed.get("decision") or "fail").strip().lower()
        if decision not in {"continue", "complete", "request_approval", "fail"}:
            decision = "fail"

        raw_calls = parsed.get("tool_calls") or []
        proposals: list[ToolCallProposal] = []
        if isinstance(raw_calls, list):
            for item in raw_calls[:5]:
                if isinstance(item, dict) and isinstance(item.get("tool_name"), str):
                    args = item.get("arguments") if isinstance(item.get("arguments"), dict) else {}
                    proposals.append(ToolCallProposal(tool_name=item["tool_name"].strip(), arguments=args))

        return ProviderResponse(
            provider_name=self.name,
            model_name=str(raw.get("model") or model_name),
            decision=decision,
            reasoning_summary=str(parsed.get("reasoning_summary") or "")[:1000],
            tool_calls=proposals,
            final_output=parsed.get("final_output") if isinstance(parsed.get("final_output"), dict) else None,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            duration_ms=duration_ms,
        )
