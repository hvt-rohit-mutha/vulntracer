"""What every AI connector offers, in terms that do not depend on the AI company.

A connector starts a chat. The chat sends messages and tool results, and returns the model's
reply. Each chat keeps the conversation in its provider's own format, so nothing is lost
between turns.
"""

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    """A JSON schema for the tool's input."""


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    error: str = ""
    """Set when the model's input could not be read. It is sent back to the model."""


@dataclass(frozen=True)
class ToolResult:
    call_id: str
    content: str
    is_error: bool = False


Stop = Literal["done", "refused", "too_long"]


@dataclass(frozen=True)
class Reply:
    text: str = ""
    calls: list[ToolCall] = field(default_factory=list)
    stop: Stop = "done"
    detail: str = ""
    """Why the model stopped, when it refused."""
    fallback_model: str = ""
    """Set when the model asked for declined and another one answered instead."""


class ConnectorError(Exception):
    """The AI service could not be used. The message says why, without any key."""


class Chat(Protocol):
    def send(self, text: str = "", results: list[ToolResult] | None = None) -> Reply:
        """Send tool results for the last reply, and then text, if any."""
        ...


class Connector(Protocol):
    @property
    def description(self) -> str:
        """Which model at which address, for the person running Vulntracer."""
        ...

    def start(self, system: str, tools: list[Tool]) -> Chat: ...
