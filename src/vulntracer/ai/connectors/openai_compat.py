"""OpenAI, and any service that speaks OpenAI's chat completions format.

With base_url, this also reaches OpenRouter, Google Gemini, xAI Grok, DeepSeek, or a model on
your own computer through Ollama. Only the common parts of the format are used, so that each of
them works the same way.
"""

import json
from typing import Any

import openai

from .base import ConnectorError, Reply, Tool, ToolCall, ToolResult


class OpenAIConnector:
    def __init__(
        self,
        model: str,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        client: Any = None,
    ) -> None:
        self.model = model
        self.address = base_url or "api.openai.com"
        if client is None and not api_key and not base_url:
            raise ConnectorError(
                "No OpenAI API key was found. Save one with: vulntracer config set-key openai"
                " (or set OPENAI_API_KEY)."
            )
        # Local servers such as Ollama need no key, but the SDK insists on one.
        self.client: Any = client or openai.OpenAI(
            api_key=api_key or "no-key", base_url=base_url, max_retries=4
        )

    @property
    def description(self) -> str:
        return f"{self.model} at {self.address}"

    def start(self, system: str, tools: list[Tool]) -> "OpenAIChat":
        return OpenAIChat(self, system, tools)


class OpenAIChat:
    def __init__(self, connector: OpenAIConnector, system: str, tools: list[Tool]) -> None:
        self.connector = connector
        self.tools: list[dict[str, Any]] = [
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                },
            }
            for tool in tools
        ]
        self.messages: list[dict[str, Any]] = [{"role": "system", "content": system}]

    def send(self, text: str = "", results: list[ToolResult] | None = None) -> Reply:
        for result in results or []:
            content = f"Error: {result.content}" if result.is_error else result.content
            self.messages.append(
                {"role": "tool", "tool_call_id": result.call_id, "content": content}
            )
        if text:
            self.messages.append({"role": "user", "content": text})
        connector = self.connector
        try:
            response = connector.client.chat.completions.create(
                model=connector.model, messages=self.messages, tools=self.tools
            )
        except openai.APIError as error:
            raise ConnectorError(explain(error, connector.address)) from error
        if not response.choices:
            raise ConnectorError(f"{connector.address} returned an empty reply.")
        return self._reply(response)

    def _reply(self, response: Any) -> Reply:
        choice = response.choices[0]
        message = choice.message
        refusal = getattr(message, "refusal", None)
        if refusal or choice.finish_reason == "content_filter":
            return Reply(stop="refused", detail=str(refusal or "content filter"))

        raw_calls = [c for c in message.tool_calls or [] if getattr(c, "function", None)]
        entry: dict[str, Any] = {"role": "assistant", "content": message.content or ""}
        if raw_calls:
            entry["tool_calls"] = [
                {
                    "id": c.id,
                    "type": "function",
                    "function": {"name": c.function.name, "arguments": c.function.arguments},
                }
                for c in raw_calls
            ]
        self.messages.append(entry)
        if choice.finish_reason == "length":
            return Reply(stop="too_long")
        return Reply(
            text=(message.content or "").strip(),
            calls=[_call(c) for c in raw_calls],
        )


def _call(raw: Any) -> ToolCall:
    try:
        arguments = json.loads(raw.function.arguments or "{}")
    except json.JSONDecodeError:
        return ToolCall(raw.id, raw.function.name, {}, error="The input was not valid JSON.")
    if not isinstance(arguments, dict):
        return ToolCall(raw.id, raw.function.name, {}, error="The input must be a JSON object.")
    return ToolCall(raw.id, raw.function.name, arguments)


def explain(error: openai.APIError, address: str) -> str:
    """A message for the person running Vulntracer. Keys never appear in it."""
    if isinstance(error, openai.AuthenticationError):
        return (
            f"{address} did not accept the API key. Save one with:"
            " vulntracer config set-key openai (or set OPENAI_API_KEY)."
        )
    if isinstance(error, openai.PermissionDeniedError):
        return "This API key may not use that model. Check your organisation's access."
    if isinstance(error, openai.NotFoundError):
        return f"{address} does not know that model. Check: vulntracer config set model <name>."
    if isinstance(error, openai.RateLimitError):
        return f"The rate limit at {address} was reached, even after retrying. Try again later."
    if isinstance(error, openai.APIConnectionError):
        return f"Could not reach {address}. Check the network and the base_url setting."
    if isinstance(error, openai.APIStatusError):
        return f"{address} returned an error ({error.status_code}): {error.message}"
    return f"{address} returned an error: {error}"
