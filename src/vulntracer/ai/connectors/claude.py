"""Claude, through Anthropic's own SDK.

The model thinks on every turn and its replies are sent back unchanged, so it keeps its
reasoning between tool calls. Tools are strict, so tool input always matches its schema.

For the models that support it, a server-side fallback is on: if a model declines a request,
Anthropic runs it again on another model in the same call. The report names the model that
answered.
"""

from typing import Any

import anthropic

from .base import ConnectorError, Reply, Tool, ToolCall, ToolResult

FALLBACK_MODELS = frozenset(
    {
        "claude-fable-5-2",
        "claude-fable-5-1",
        "claude-opus-5-5",
        "claude-opus-5",
        "claude-sonnet-5-5",
    }
)
_FALLBACK_BETA = "server-side-fallback-2026-07-01"
_MAX_TOKENS = 16000
_NO_KEY = (
    "No Claude API key was found. Save one with: vulntracer config set-key claude"
    " (or set ANTHROPIC_API_KEY, or sign in with: ant auth login)."
)
_BEFORE_FALLBACK_KEPT = {"text", "fallback"}
"""After a mid-reply fallback, only these blocks from before it are sent back."""


class ClaudeConnector:
    def __init__(
        self,
        model: str,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        effort: str | None = "high",
        client: Any = None,
    ) -> None:
        self.model = model
        self.effort = effort
        self.fallbacks = model in FALLBACK_MODELS
        self.address = base_url or "api.anthropic.com"
        # With no key, the SDK looks for ANTHROPIC_AUTH_TOKEN or an `ant auth login` sign-in.
        try:
            self.client = client or anthropic.Anthropic(
                api_key=api_key, base_url=base_url, max_retries=4
            )
        except anthropic.AnthropicError as error:
            raise ConnectorError(_NO_KEY) from error

    @property
    def description(self) -> str:
        extra = ", fallback on refusal" if self.fallbacks else ""
        return f"Claude {self.model} at {self.address}{extra}"

    def start(self, system: str, tools: list[Tool]) -> "ClaudeChat":
        return ClaudeChat(self, system, tools)


class ClaudeChat:
    def __init__(self, connector: ClaudeConnector, system: str, tools: list[Tool]) -> None:
        self.connector = connector
        self.system = system
        self.tools: list[dict[str, Any]] = [
            {
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.parameters,
                "strict": True,
            }
            for tool in tools
        ]
        self.messages: list[dict[str, Any]] = []

    def send(self, text: str = "", results: list[ToolResult] | None = None) -> Reply:
        content: list[dict[str, Any]] = [
            {
                "type": "tool_result",
                "tool_use_id": result.call_id,
                "content": result.content,
                "is_error": result.is_error,
            }
            for result in results or []
        ]
        if text:
            content.append({"type": "text", "text": text})
        self.messages.append({"role": "user", "content": content})
        return self._reply(self._create())

    def _create(self) -> Any:
        connector = self.connector
        params: dict[str, Any] = {
            "model": connector.model,
            "max_tokens": _MAX_TOKENS,
            "system": self.system,
            "tools": self.tools,
            "messages": self.messages,
            "cache_control": {"type": "ephemeral"},
        }
        if connector.effort:
            params["output_config"] = {"effort": connector.effort}
        try:
            if connector.fallbacks:
                return connector.client.beta.messages.create(
                    **params, betas=[_FALLBACK_BETA], fallbacks="default"
                )
            return connector.client.messages.create(**params)
        except anthropic.APIError as error:
            raise ConnectorError(explain(error, connector.address)) from error
        except TypeError as error:
            # The SDK finds no key or sign-in only when it sends the first request.
            if "authentication" in str(error):
                raise ConnectorError(_NO_KEY) from error
            raise

    def _reply(self, response: Any) -> Reply:
        blocks = list(response.content)
        boundary = max((i for i, b in enumerate(blocks) if b.type == "fallback"), default=-1)
        kept = [b for i, b in enumerate(blocks) if i >= boundary or b.type in _BEFORE_FALLBACK_KEPT]
        current = blocks[boundary + 1 :]
        usage = getattr(response, "usage", None)
        fell_back = any(
            getattr(step, "type", "") == "fallback_message"
            for step in getattr(usage, "iterations", None) or []
        )
        model = str(response.model) if fell_back or boundary >= 0 else ""

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) or "not given"
            return Reply(stop="refused", detail=f"category: {category}", fallback_model=model)
        if kept:
            self.messages.append({"role": "assistant", "content": kept})
        if response.stop_reason in ("max_tokens", "model_context_window_exceeded"):
            return Reply(stop="too_long", fallback_model=model)
        return Reply(
            text="\n".join(b.text for b in current if b.type == "text").strip(),
            calls=[
                ToolCall(id=b.id, name=b.name, arguments=dict(b.input))
                for b in current
                if b.type == "tool_use"
            ],
            fallback_model=model,
        )


def explain(error: anthropic.APIError, address: str) -> str:
    """A message for the person running Vulntracer. Keys never appear in it."""
    if isinstance(error, anthropic.AuthenticationError):
        return (
            "Anthropic did not accept the API key. Save one with:"
            " vulntracer config set-key claude (or set ANTHROPIC_API_KEY)."
        )
    if isinstance(error, anthropic.PermissionDeniedError):
        return "This API key may not use that model. Check your organisation's access."
    if isinstance(error, anthropic.NotFoundError):
        return "Anthropic does not know that model. Check: vulntracer config set model <name>."
    if isinstance(error, anthropic.RateLimitError):
        return "Anthropic's rate limit was reached, even after retrying. Try again later."
    if isinstance(error, anthropic.APIConnectionError):
        return f"Could not reach {address}. Check the network and the base_url setting."
    if isinstance(error, anthropic.APIStatusError):
        return f"Anthropic returned an error ({error.status_code}): {error.message}"
    return f"Anthropic returned an error: {error}"
