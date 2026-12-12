"""routed_generate on all three providers against mocked HTTP: the real SDKs
build the requests, a transport answers them, no network."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any, Callable

import httpx
import pytest

from kielo_shared import llmroute
from kielo_shared.seam.llm import (
    Error,
    RoutedClient,
    SchemaMismatch,
    claude_effort,
    openai_effort,
    routed_generate,
    routed_generate_sync,
    routed_stream,
)
from kielo_shared.seam.llm.schema import native_schema, validate, wrap_root

SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string", "minLength": 3},
        "level": {"type": "integer", "minimum": 1},
        "tags": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["title", "level"],
}
GOOD = {"title": "Kissa", "level": 2, "tags": ["a"]}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    llmroute.set_client_for_test(None)
    rows: list[tuple[str, str, dict]] = []

    class _Rec:
        def record(self, family, model, **kw):
            rows.append((family, model, kw))

    monkeypatch.setattr(llmroute, "_recorder", _Rec())
    yield rows
    llmroute.set_client_for_test(None)


def _route(monkeypatch, model: str, provider: str, thinking: int = -1):
    monkeypatch.setattr(
        llmroute,
        "resolve",
        lambda family, default, dt=-1, dp="", key=None: llmroute.Route(
            model, thinking, 0.0, provider
        ),
    )


class _Wire:
    """Answers each request from `replies` in order and keeps what was sent."""

    def __init__(self, replies: list[Any]):
        self.replies = list(replies)
        self.bodies: list[dict] = []
        self.urls: list[str] = []

    def handle(self, request) -> Any:
        raw = request.read()
        self.bodies.append(json.loads(raw) if raw else {})
        self.urls.append(str(request.url))
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, str):
            return reply
        return reply


def _anthropic_msg(text: str, tin=100, tout=40, stop="end_turn") -> dict:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-5-5",
        "content": [{"type": "text", "text": text}],
        "stop_reason": stop,
        "usage": {"input_tokens": tin, "output_tokens": tout},
    }


def _openai_msg(text: str, tin=90, tout=30, reasoning=0) -> dict:
    return {
        "id": "c1",
        "object": "chat.completion",
        "created": 1,
        "model": "gpt-5.4",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": text},
            }
        ],
        "usage": {
            "prompt_tokens": tin,
            "completion_tokens": tout,
            "total_tokens": tin + tout,
            "completion_tokens_details": {"reasoning_tokens": reasoning},
        },
    }


def _gemini_msg(text: str, tin=80, tout=20, think=5) -> dict:
    return {
        "candidates": [
            {
                "content": {"role": "model", "parts": [{"text": text}]},
                "finishReason": "STOP",
            }
        ],
        "usageMetadata": {
            "promptTokenCount": tin,
            "candidatesTokenCount": tout,
            "thoughtsTokenCount": think,
        },
    }


def _anthropic_client(wire: _Wire):
    import anthropic
    import httpx2

    def handler(request):
        reply = wire.handle(request)
        if isinstance(reply, str):
            return httpx2.Response(
                200, text=reply, headers={"content-type": "text/event-stream"}
            )
        return httpx2.Response(200, json=reply)

    return anthropic.AsyncAnthropic(
        api_key="k",
        max_retries=0,
        http_client=anthropic.DefaultAsyncHttpxClient(
            transport=httpx2.MockTransport(handler)
        ),
    )


def _openai_client(wire: _Wire):
    import openai

    def handler(request):
        reply = wire.handle(request)
        if isinstance(reply, str):
            return httpx.Response(
                200, text=reply, headers={"content-type": "text/event-stream"}
            )
        return httpx.Response(200, json=reply)

    return openai.AsyncOpenAI(
        api_key="k",
        max_retries=0,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


def _real_genai() -> None:
    """Another test module may have left a stub in sys.modules; drop it."""
    stub = sys.modules.get("google.genai")
    if stub is not None and not hasattr(stub, "Client"):
        for name in [
            n for n in sys.modules if n == "google" or n.startswith("google.")
        ]:
            del sys.modules[name]


def _gemini_client(wire: _Wire):
    _real_genai()
    from google import genai
    from google.genai import types

    def handler(request):
        reply = wire.handle(request)
        if isinstance(reply, str):
            return httpx.Response(
                200, text=reply, headers={"content-type": "text/event-stream"}
            )
        return httpx.Response(200, json=reply)

    return genai.Client(
        api_key="k",
        http_options=types.HttpOptions(
            async_client_args={"transport": httpx.MockTransport(handler)}
        ),
    )


def run(coro):
    return asyncio.run(coro)


def test_effort_mapping_is_shared():
    assert [claude_effort(b) for b in (None, -1, 0, 512, 1024, 4096)] == [
        None,
        None,
        "low",
        "low",
        "low",
        "medium",
    ]
    assert [openai_effort(b) for b in (None, -1, 0, 512, 1024, 4096)] == [
        None,
        None,
        "none",
        "low",
        "low",
        "medium",
    ]


def test_anthropic_native_schema_no_temperature_effort_and_usage(monkeypatch, _env):
    _route(monkeypatch, "claude-sonnet-5-5", "anthropic", thinking=512)
    wire = _Wire([_anthropic_msg(json.dumps(GOOD))])
    client = RoutedClient(anthropic_client=_anthropic_client(wire))
    result = run(
        routed_generate(
            "content_ingest",
            "make one",
            default_model="gemini-x",
            schema=SCHEMA,
            temperature=0.2,
            system_prompt="sys",
            client=client,
        )
    )
    body = wire.bodies[0]
    assert result.data == GOOD and result.provider == "anthropic"
    assert "temperature" not in body
    assert body["model"] == "claude-sonnet-5-5"
    assert body["system"] == "sys"
    assert body["output_config"]["effort"] == "low"
    fmt = body["output_config"]["format"]
    assert fmt["type"] == "json_schema"
    assert fmt["schema"]["additionalProperties"] is False
    assert "minLength" not in fmt["schema"]["properties"]["title"]
    family, model, kw = _env[0]
    assert (family, model) == ("content_ingest", "claude-sonnet-5-5")
    assert (kw["input_tokens"], kw["output_tokens"]) == (100, 40)


def test_anthropic_repairs_once_then_gives_up(monkeypatch):
    _route(monkeypatch, "claude-sonnet-5-5", "anthropic")
    wire = _Wire([_anthropic_msg('{"title": "x"}'), _anthropic_msg(json.dumps(GOOD))])
    client = RoutedClient(anthropic_client=_anthropic_client(wire))
    result = run(
        routed_generate(
            "content_ingest", "p", default_model="m", schema=SCHEMA, client=client
        )
    )
    assert result.repaired and result.data == GOOD
    turns = wire.bodies[1]["messages"]
    assert [t["role"] for t in turns] == ["user", "assistant", "user"]
    assert "missing required property 'level'" in turns[2]["content"]

    bad = _Wire([_anthropic_msg("not json")])
    client = RoutedClient(anthropic_client=_anthropic_client(bad))
    with pytest.raises(SchemaMismatch):
        run(
            routed_generate(
                "content_ingest", "p", default_model="m", schema=SCHEMA, client=client
            )
        )
    assert len(bad.bodies) == 2


def test_openai_strict_json_schema_and_reasoning_params(monkeypatch, _env):
    _route(monkeypatch, "gpt-5.4", "openai", thinking=0)
    wire = _Wire([_openai_msg(json.dumps(GOOD), reasoning=10)])
    client = RoutedClient(openai_client=_openai_client(wire))
    result = run(
        routed_generate(
            "web_ingest",
            "p",
            default_model="gemini-x",
            schema=SCHEMA,
            temperature=0.2,
            max_tokens=500,
            client=client,
        )
    )
    body = wire.bodies[0]
    fmt = body["response_format"]
    assert result.data == GOOD
    assert fmt["type"] == "json_schema" and fmt["json_schema"]["strict"] is True
    strict = fmt["json_schema"]["schema"]
    assert strict["required"] == ["title", "level", "tags"]
    assert strict["properties"]["tags"]["type"] == ["array", "null"]
    assert "temperature" not in body
    assert body["reasoning_effort"] == "none"
    assert body["max_completion_tokens"] == 500
    _, _, kw = _env[0]
    assert (kw["input_tokens"], kw["output_tokens"], kw["thinking_tokens"]) == (
        90,
        20,
        10,
    )


def test_openai_keeps_temperature_on_non_reasoning_model(monkeypatch):
    _route(monkeypatch, "gpt-4.1", "openai")
    wire = _Wire([_openai_msg("hello")])
    client = RoutedClient(openai_client=_openai_client(wire))
    run(routed_generate("f", "p", default_model="m", temperature=0.3, client=client))
    assert wire.bodies[0]["temperature"] == 0.3
    assert "response_format" not in wire.bodies[0]


def test_openai_array_schema_is_wrapped_and_unwrapped(monkeypatch):
    _route(monkeypatch, "gpt-5.4", "openai")
    array = {"type": "array", "items": {"type": "string"}}
    wire = _Wire([_openai_msg(json.dumps({"result": ["a", "b"]}))])
    client = RoutedClient(openai_client=_openai_client(wire))
    result = run(
        routed_generate("f", "p", default_model="m", schema=array, client=client)
    )
    root = wire.bodies[0]["response_format"]["json_schema"]["schema"]
    assert root["type"] == "object" and "result" in root["properties"]
    assert result.data == ["a", "b"] and json.loads(result.text) == ["a", "b"]


def test_gemini_request_is_unchanged_by_default(monkeypatch, _env):
    _route(monkeypatch, "gemini-3.1-flash-lite", "google", thinking=256)
    wire = _Wire([_gemini_msg(json.dumps(GOOD))])
    client = RoutedClient(gemini_client=_gemini_client(wire))
    safety = [{"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"}]
    result = run(
        routed_generate(
            "content_ingest",
            "p",
            default_model="m",
            schema=SCHEMA,
            temperature=0.2,
            max_tokens=16384,
            provider_options={"google": {"safety_settings": safety}},
            client=client,
        )
    )
    body = wire.bodies[0]
    cfg = body["generationConfig"]
    assert result.data == GOOD and "gemini-3.1-flash-lite" in wire.urls[0]
    assert "responseSchema" not in cfg and "responseMimeType" not in cfg
    assert cfg["temperature"] == 0.2 and cfg["maxOutputTokens"] == 16384
    thinking = cfg["thinkingConfig"]
    assert (thinking.get("thinkingBudget") or thinking.get("thinking_budget")) == 256
    assert body["safetySettings"][0]["threshold"] == "BLOCK_NONE"
    _, _, kw = _env[0]
    assert (kw["input_tokens"], kw["output_tokens"], kw["thinking_tokens"]) == (
        80,
        20,
        5,
    )


def test_gemini_native_schema_opt_in(monkeypatch):
    _route(monkeypatch, "gemini-3.1-flash-lite", "google")
    wire = _Wire([_gemini_msg(json.dumps(GOOD))])
    client = RoutedClient(gemini_client=_gemini_client(wire))
    run(
        routed_generate(
            "f",
            "p",
            default_model="m",
            schema=SCHEMA,
            gemini_native_schema=True,
            client=client,
        )
    )
    cfg = wire.bodies[0]["generationConfig"]
    assert cfg["responseMimeType"] == "application/json" and "responseSchema" in cfg


def test_one_call_site_moves_between_providers_by_route(monkeypatch):
    clients = {
        "anthropic": _Wire([_anthropic_msg("A")]),
        "openai": _Wire([_openai_msg("O")]),
        "google": _Wire([_gemini_msg("G")]),
    }
    client = RoutedClient(
        anthropic_client=_anthropic_client(clients["anthropic"]),
        openai_client=_openai_client(clients["openai"]),
        gemini_client=_gemini_client(clients["google"]),
    )
    out = {}
    for provider, model in (
        ("anthropic", "claude-sonnet-5-5"),
        ("openai", "gpt-5.4"),
        ("google", "gemini-3.1-flash-lite"),
    ):
        _route(monkeypatch, model, provider)
        out[provider] = run(
            routed_generate("ktv_ai", "hi", default_model="gemini-x", client=client)
        ).text
    assert out == {"anthropic": "A", "openai": "O", "google": "G"}


def test_messages_become_chat_turns(monkeypatch):
    _route(monkeypatch, "claude-sonnet-5-5", "anthropic")
    wire = _Wire([_anthropic_msg("ok")])
    client = RoutedClient(anthropic_client=_anthropic_client(wire))
    turns = [
        {"role": "user", "content": "a"},
        {"role": "assistant", "content": "b"},
        {"role": "user", "content": "c"},
    ]
    run(routed_generate("f", messages=turns, default_model="m", client=client))
    assert wire.bodies[0]["messages"] == turns


def test_streaming_per_provider(monkeypatch):
    anthropic_sse = "".join(
        f"event: {e}\ndata: {json.dumps(d)}\n\n"
        for e, d in [
            (
                "message_start",
                {
                    "type": "message_start",
                    "message": {**_anthropic_msg(""), "content": []},
                },
            ),
            (
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "text", "text": ""},
                },
            ),
            (
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": "Hel"},
                },
            ),
            (
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": "lo"},
                },
            ),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
            (
                "message_delta",
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": "end_turn"},
                    "usage": {"output_tokens": 4},
                },
            ),
            ("message_stop", {"type": "message_stop"}),
        ]
    )
    openai_sse = (
        "".join(
            f"data: {json.dumps(c)}\n\n"
            for c in [
                {
                    "id": "1",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": "gpt-5.4",
                    "choices": [{"index": 0, "delta": {"content": "Hel"}}],
                },
                {
                    "id": "1",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": "gpt-5.4",
                    "choices": [{"index": 0, "delta": {"content": "lo"}}],
                },
            ]
        )
        + "data: [DONE]\n\n"
    )
    gemini_sse = "".join(
        f"data: {json.dumps(_gemini_msg(t))}\r\n\r\n" for t in ("Hel", "lo")
    )

    async def collect(client, family):
        return "".join(
            [
                t
                async for t in routed_stream(
                    family, "p", default_model="m", client=client
                )
            ]
        )

    cases = [
        (
            "anthropic",
            "claude-sonnet-5-5",
            RoutedClient(
                anthropic_client=_anthropic_client(_StreamWire(anthropic_sse))
            ),
        ),
        (
            "openai",
            "gpt-5.4",
            RoutedClient(openai_client=_openai_client(_Wire([openai_sse]))),
        ),
        (
            "google",
            "gemini-3.1-flash-lite",
            RoutedClient(gemini_client=_gemini_client(_Wire([gemini_sse]))),
        ),
    ]
    for provider, model, client in cases:
        _route(monkeypatch, model, provider)
        assert run(collect(client, "f")) == "Hello", provider


class _StreamWire(_Wire):
    def __init__(self, sse: str):
        super().__init__([sse])


def test_sync_entrypoint_uses_one_background_loop(monkeypatch):
    _route(monkeypatch, "claude-sonnet-5-5", "anthropic")
    wire = _Wire([_anthropic_msg("one")])
    client = RoutedClient(anthropic_client=_anthropic_client(wire))
    first = routed_generate_sync("f", "p", default_model="m", client=client)
    wire.replies = [_anthropic_msg("two")]
    second = routed_generate_sync("f", "p", default_model="m", client=client)
    assert (first.text, second.text) == ("one", "two")


def test_empty_prompt_is_refused():
    with pytest.raises(Error):
        run(routed_generate("f", "", default_model="m", client=RoutedClient()))


def test_schema_helpers():
    assert validate(GOOD, SCHEMA) == []
    assert validate({"title": "ab", "level": 0}, SCHEMA)
    assert validate({"level": 1}, SCHEMA)
    assert validate({"title": "abc", "level": "1"}, SCHEMA)
    assert validate([1], {"type": "ARRAY", "items": {"type": "STRING"}})
    assert validate(None, {"type": "string", "nullable": True}) == []
    nested = native_schema(
        {
            "type": "object",
            "properties": {
                "a": {"type": "object", "properties": {"b": {"type": "string"}}}
            },
        },
        all_required=False,
    )
    assert nested["properties"]["a"]["additionalProperties"] is False
    assert wrap_root({"type": "array"})["required"] == ["result"]


def test_declare_drivable_follows_keys(monkeypatch):
    declared: dict = {}
    monkeypatch.setattr(llmroute, "_DRIVABLE", declared)
    monkeypatch.setattr(llmroute, "_queue_capability_report", lambda: None)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "x")
    assert llmroute.declare_drivable(["content_ingest"]) == ["openai"]
    assert llmroute.can_drive("content_ingest", "openai")
    assert not llmroute.can_drive("content_ingest", "anthropic")
    assert llmroute.declare_drivable(
        ["content_ingest"], {"anthropic": "from-settings"}
    ) == ["anthropic", "openai"]
    assert llmroute.can_drive("content_ingest", "anthropic")
    assert not llmroute.can_drive("web_ingest", "anthropic")
    assert llmroute.declare_drivable(llmroute.ALL_FAMILIES) == ["openai"]
    assert llmroute.can_drive("anything", "openai")


def test_pydantic_model_is_the_schema_and_judge(monkeypatch):
    pydantic = pytest.importorskip("pydantic")

    class Verdict(pydantic.BaseModel):
        ok: bool
        note: str | None = None

    _route(monkeypatch, "claude-sonnet-5-5", "anthropic")
    wire = _Wire(
        [
            _anthropic_msg('```json\n{"ok": "maybe"}\n```'),
            _anthropic_msg('{"ok": true}'),
        ]
    )
    client = RoutedClient(anthropic_client=_anthropic_client(wire))
    result = run(
        routed_generate("f", "p", default_model="m", schema=Verdict, client=client)
    )
    assert isinstance(result.data, Verdict) and result.data.ok and result.repaired
    schema = wire.bodies[0]["output_config"]["format"]["schema"]
    assert schema["properties"]["ok"]["type"] == "boolean"


def test_metrics_decorator_is_opt_in(monkeypatch):
    _route(monkeypatch, "claude-sonnet-5-5", "anthropic")
    wire = _Wire([_anthropic_msg("ok")])
    plain = RoutedClient(anthropic_client=_anthropic_client(wire))
    wrapped = RoutedClient(anthropic_client=_anthropic_client(wire), metrics=True)

    async def kinds():
        return (
            type(plain.provider("anthropic", "f")).__name__,
            type(wrapped.provider("anthropic", "f")).__name__,
        )

    assert run(kinds()) == ("AnthropicChatProvider", "MetricsDecorator")
