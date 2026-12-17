"""Connections to AI services, for `vulntracer analyze`. They need the "ai" extra (see _INSTALL)."""

from collections.abc import Mapping

from ...config import keys
from ...config.settings import Settings
from .base import Chat, Connector, ConnectorError, Reply, Tool, ToolCall, ToolResult

__all__ = [
    "Chat",
    "Connector",
    "ConnectorError",
    "Reply",
    "Tool",
    "ToolCall",
    "ToolResult",
    "make_connector",
]

_INSTALL = 'The AI connectors are not installed. Run: pip install "vulntracer[ai]"'


def make_connector(settings: Settings, variables: Mapping[str, str]) -> Connector:
    """The connector the settings ask for, with the user's own key."""
    model = settings.chosen_model()
    key, _ = keys.find_key(settings.provider, variables)
    if settings.provider == "claude":
        try:
            from .claude import ClaudeConnector
        except ImportError as error:
            raise ConnectorError(_INSTALL) from error
        return ClaudeConnector(
            model, api_key=key, base_url=settings.base_url, effort=settings.effort or "high"
        )
    try:
        from .openai_compat import OpenAIConnector
    except ImportError as error:
        raise ConnectorError(_INSTALL) from error
    return OpenAIConnector(model, api_key=key, base_url=settings.base_url)
