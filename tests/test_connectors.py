"""The AI connectors, with fake SDK clients. Nothing goes over the network."""

from types import SimpleNamespace as Obj

import httpx
import pytest

anthropic = pytest.importorskip("anthropic")
openai = pytest.importorskip("openai")

from vulntracer.ai.connectors import make_connector  # noqa: E402
from vulntracer.ai.connectors.base import ConnectorError, Tool, ToolResult  # noqa: E402
from vulntracer.ai.connectors.claude import ClaudeConnector  # noqa: E402
from vulntracer.ai.connectors.openai_compat import OpenAIConnector  # noqa: E402
from vulntracer.config import keys  # noqa: E402
from vulntracer.config.settings import Settings, SettingsError  # noqa: E402

TOOLS = [Tool("search_code", "Find text.", {"type": "object", "properties": {}})]


class FakeEndpoint:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []

    def create(self, **request):
        self.requests.append(request)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def claude_client(*responses):
    plain, beta = FakeEndpoint(*responses), FakeEndpoint(*responses)
    return Obj(messages=plain, beta=Obj(messages=beta)), plain, beta


def message(*blocks, stop="tool_use", model="claude-opus-5-5", **extra):
    return Obj(content=list(blocks), stop_reason=stop, model=model, **extra)


def text(value):
    return Obj(type="text", text=value)


def tool_use(id, name="search_code", **arguments):
    return Obj(type="tool_use", id=id, name=name, input=arguments)


def status_error(kind, code):
    response = httpx.Response(code, request=httpx.Request("POST", "https://api.example"))
    return kind("secret-free message", response=response, body=None)


# Claude


def test_claude_requests_use_strict_tools_caching_and_effort():
    client, plain, beta = claude_client(message(tool_use("t1", text="x")))
    chat = ClaudeConnector("claude-opus-5-5", client=client, effort="high").start("sys", TOOLS)

    reply = chat.send(text="hello")

    request = beta.requests[0]
    assert request["tools"][0]["strict"] is True
    assert request["cache_control"] == {"type": "ephemeral"}
    assert request["output_config"] == {"effort": "high"}
    assert (request["fallbacks"], request["betas"]) == (
        "default",
        ["server-side-fallback-2026-07-01"],
    )
    assert "thinking" not in request and "tool_choice" not in request
    assert plain.requests == []
    assert reply.calls[0].arguments == {"text": "x"}


def test_models_without_server_side_fallback_use_the_plain_endpoint():
    client, plain, beta = claude_client(message(text("done"), stop="end_turn"))
    connector = ClaudeConnector("claude-haiku-5-5", client=client)

    connector.start("sys", TOOLS).send(text="hello")

    assert len(plain.requests) == 1 and beta.requests == []
    assert "fallback" not in connector.description


def test_replies_are_sent_back_unchanged_with_the_tool_results():
    thinking = Obj(type="thinking", thinking="", signature="sig")
    client, _, beta = claude_client(
        message(thinking, tool_use("t1")), message(text("ok"), stop="end_turn")
    )
    chat = ClaudeConnector("claude-opus-5-5", client=client).start("sys", TOOLS)

    chat.send(text="hello")
    chat.send(results=[ToolResult("t1", "3 lines", is_error=False)])

    messages = beta.requests[1]["messages"]
    assert messages[1] == {"role": "assistant", "content": [thinking, tool_use("t1")]}
    assert messages[2]["content"][0] == {
        "type": "tool_result",
        "tool_use_id": "t1",
        "content": "3 lines",
        "is_error": False,
    }


def test_after_a_mid_reply_fallback_only_text_before_it_is_sent_back():
    before = [Obj(type="thinking", thinking="", signature="s"), text("partial"), tool_use("old")]
    boundary = Obj(type="fallback", **{"from_": Obj(model="claude-opus-5-5")})
    after = [text("continuing"), tool_use("new")]
    usage = Obj(iterations=[Obj(type="message"), Obj(type="fallback_message")])
    client, _, beta = claude_client(
        message(*before, boundary, *after, model="claude-opus-5", usage=usage),
        message(text("ok"), stop="end_turn"),
    )
    chat = ClaudeConnector("claude-opus-5-5", client=client).start("sys", TOOLS)

    reply = chat.send(text="hello")
    chat.send(results=[ToolResult("new", "done")])

    assert [c.id for c in reply.calls] == ["new"]
    assert reply.fallback_model == "claude-opus-5"
    echoed = beta.requests[1]["messages"][1]["content"]
    assert [b.type for b in echoed] == ["text", "fallback", "text", "tool_use"]


def test_a_refusal_is_reported_with_its_category():
    refused = message(stop="refusal", stop_details=Obj(category="cyber"))
    client, _, _ = claude_client(refused)

    reply = ClaudeConnector("claude-opus-5-5", client=client).start("s", TOOLS).send(text="x")

    assert (reply.stop, reply.detail) == ("refused", "category: cyber")


def test_a_reply_cut_off_for_length_is_reported():
    client, _, _ = claude_client(message(text("..."), stop="max_tokens"))

    reply = ClaudeConnector("claude-opus-5-5", client=client).start("s", TOOLS).send(text="x")

    assert reply.stop == "too_long"


@pytest.mark.parametrize(
    ("kind", "code", "wanted"),
    [
        ("AuthenticationError", 401, "did not accept the API key"),
        ("PermissionDeniedError", 403, "may not use that model"),
        ("NotFoundError", 404, "does not know that model"),
        ("RateLimitError", 429, "rate limit"),
    ],
)
def test_claude_errors_are_explained(kind, code, wanted):
    client, _, _ = claude_client(status_error(getattr(anthropic, kind), code))

    with pytest.raises(ConnectorError, match=wanted):
        ClaudeConnector("claude-opus-5-5", client=client).start("s", TOOLS).send(text="x")


# OpenAI-compatible


def completion(content="", calls=(), finish="tool_calls", refusal=None):
    tool_calls = [
        Obj(id=id, type="function", function=Obj(name=name, arguments=arguments))
        for id, name, arguments in calls
    ]
    message = Obj(content=content, tool_calls=tool_calls or None, refusal=refusal)
    return Obj(choices=[Obj(message=message, finish_reason=finish)], model="gpt-test-2026")


def openai_chat(*responses):
    endpoint = FakeEndpoint(*responses)
    client = Obj(chat=Obj(completions=endpoint))
    return OpenAIConnector("gpt-test", client=client).start("sys", TOOLS), endpoint


def test_openai_tool_calls_and_results():
    chat, endpoint = openai_chat(
        completion(calls=[("c1", "search_code", '{"text": "x"}')]),
        completion("done", finish="stop"),
    )

    reply = chat.send(text="hello")
    chat.send(results=[ToolResult("c1", "no lines", is_error=True)])

    assert reply.calls[0].arguments == {"text": "x"} and reply.fallback_model == ""
    first, second = endpoint.requests
    assert first["tools"][0]["function"]["name"] == "search_code"
    assert first["messages"][0] == {"role": "system", "content": "sys"}
    assert second["messages"][-2] == {  # the last one is the reply that followed
        "role": "tool",
        "tool_call_id": "c1",
        "content": "Error: no lines",
    }


def test_openai_bad_json_becomes_a_tool_error():
    chat, _ = openai_chat(completion(calls=[("c1", "search_code", "{not json")]))

    assert chat.send(text="x").calls[0].error == "The input was not valid JSON."


@pytest.mark.parametrize(
    ("response", "stop"),
    [
        (completion(refusal="I can't help with that."), "refused"),
        (completion(finish="content_filter"), "refused"),
        (completion("...", finish="length"), "too_long"),
    ],
)
def test_openai_stops(response, stop):
    chat, _ = openai_chat(response)

    assert chat.send(text="x").stop == stop


def test_openai_errors_are_explained():
    chat, _ = openai_chat(status_error(openai.AuthenticationError, 401))

    with pytest.raises(ConnectorError, match="did not accept the API key"):
        chat.send(text="x")


def test_openai_needs_a_key_unless_a_base_url_is_given():
    with pytest.raises(ConnectorError, match="No OpenAI API key"):
        OpenAIConnector("gpt-test")

    assert "localhost" in OpenAIConnector("llama", base_url="http://localhost:11434/v1").description


# Choosing a connector


def test_make_connector_uses_the_saved_key(monkeypatch):
    monkeypatch.setattr(keys, "find_key", lambda provider, variables: ("sk-test", "test"))

    claude = make_connector(Settings(), {})
    other = make_connector(Settings(provider="openai", model="gpt-test"), {})

    assert isinstance(claude, ClaudeConnector) and claude.model == "claude-opus-5-5"
    assert isinstance(other, OpenAIConnector) and other.model == "gpt-test"


def test_make_connector_needs_an_openai_model(monkeypatch):
    with pytest.raises(SettingsError):
        make_connector(Settings(provider="openai"), {})


def test_claude_without_any_key_or_sign_in_is_explained():
    client, _, _ = claude_client(TypeError('"Could not resolve authentication method."'))

    with pytest.raises(ConnectorError, match="No Claude API key"):
        ClaudeConnector("claude-opus-5-5", client=client).start("s", TOOLS).send(text="x")
