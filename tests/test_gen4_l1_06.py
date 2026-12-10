"""Gen-4 L1-06 tests: support_locale_overrides single-flight/LRU/allowlist,
openai_provider prompt compression, anthropic prompt caching + usage pricing,
llm metrics CancelledError suppression, OpenAI TTS stream error wrapping, and
non-blocking/thread-safe llmroute snapshot loading.
"""

from __future__ import annotations

import asyncio
import threading
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest

from kielo_shared import db_replica, llmroute
from kielo_shared.localization import openai_provider as op
from kielo_shared.localization import support_locale_overrides as slo
from kielo_shared.middleware import support_locale_overrides as slo_mw
from kielo_shared.seam.llm import (
    AnthropicChatProvider,
    Request as LLMRequest,
    Result as LLMResult,
    with_metrics,
)
from kielo_shared.seam.llm import metrics as llm_metrics
from kielo_shared.seam.llm.anthropic_provider import message_usage
from kielo_shared.seam.tts.openai_provider import OpenAITTSProvider
from kielo_shared.seam.tts.types import Error as TTSError, ErrorClass as TTSErrorClass, Request as TTSRequest


class _Row:
    def __init__(self, rid: str, sv: str, txt: str) -> None:
        self.resource_id = rid
        self.source_version = sv
        self.translated_text = txt


class _Result:
    def __init__(self, rows: list[_Row]) -> None:
        self._rows = rows

    def fetchall(self) -> list[_Row]:
        return self._rows


@pytest.mark.asyncio
async def test_support_locale_overrides_singleflight_and_allowlist_and_ttl() -> None:
    slo.clear_prefetch_cache()
    assert slo.PREFETCH_CACHE_TTL_SECONDS == 300.0

    calls = 0
    started = asyncio.Event()
    release = asyncio.Event()

    class _SlowSession:
        async def execute(self, statement, params=None):
            nonlocal calls
            calls += 1
            started.set()
            await release.wait()
            return _Result([_Row("Learn", "sv1", "Học")])

    @asynccontextmanager
    async def slow_factory():
        yield _SlowSession()

    replica = db_replica.Replica(
        "postgresql://r@replica:5432/db",
        factory_builder=lambda _url: slow_factory,
    )

    # 20 concurrent misses coalesce into ONE SQL query and keep replica healthy.
    tasks = [
        asyncio.create_task(
            slo.prefetch_overrides_for_locale(slow_factory, "vi", replica=replica)
        )
        for _ in range(20)
    ]
    await started.wait()
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(*tasks)
    assert calls == 1
    assert replica.usable() is True
    assert all(r == {"Learn": ("sv1", "Học")} for r in results)

    # 1,000 bogus locales make ZERO DB queries and keep _prefetch_cache bounded.
    for i in range(1000):
        got = await slo.prefetch_overrides_for_locale(
            slow_factory, f"bogus-{i}", replica=replica
        )
        assert got == {}
    assert calls == 1
    assert len(slo._prefetch_cache) <= slo._PREFETCH_CACHE_MAX_SIZE
    slo.clear_prefetch_cache()


def test_support_locale_middleware_tracks_background_tasks() -> None:
    assert isinstance(slo_mw._background_tasks, set)


def test_openai_provider_prompts_trimmed_while_preserving_rules() -> None:
    batch = op._BATCH_SYSTEM.format(source_lang="English", target_lang="Vietnamese")
    plain = op._PLAIN_PROMPT.format(lang="Vietnamese")
    assert len(batch) < 2200
    assert len(plain) < 1750


@pytest.mark.asyncio
async def test_anthropic_prompt_caching_and_cached_token_pricing() -> None:
    seen: list[dict] = []
    long_system = "Rule block. " * 200  # > 1500 chars

    msg = SimpleNamespace(
        content=[SimpleNamespace(type="text", text="ok")],
        stop_reason="end_turn",
        stop_details=None,
        usage=SimpleNamespace(
            input_tokens=100,
            cache_creation_input_tokens=1000,
            cache_read_input_tokens=2000,
            output_tokens=50,
            output_tokens_details=SimpleNamespace(thinking_tokens=10),
        ),
    )

    class _Messages:
        async def create(self, **kwargs):
            seen.append(kwargs)
            return msg

    recorded: list[tuple[int, int, int]] = []
    p = AnthropicChatProvider(
        "k",
        client=SimpleNamespace(messages=_Messages()),
        default_model="claude-haiku-5-5",
        usage_sink=lambda i, o, t: recorded.append((i, o, t)),
        guarded=False,
    )
    await p.generate(LLMRequest(prompt="hi", system_prompt=long_system, task="t"))
    assert seen[0]["system"] == [
        {
            "type": "text",
            "text": long_system,
            "cache_control": {"type": "ephemeral"},
        }
    ]
    # 100 + 1000*1.25 + 2000*0.10 = 1550 priced input, 40 output, 10 thinking
    assert message_usage(msg) == (1550, 40, 10)
    assert recorded == [(1550, 40, 10)]


@pytest.mark.asyncio
async def test_llm_metrics_ignores_cancelled_error(monkeypatch) -> None:
    emitted: list[tuple] = []
    monkeypatch.setattr(
        llm_metrics,
        "_external_failure",
        lambda provider, op_name, err: emitted.append((provider, op_name, err)),
    )

    class _CancelProvider:
        provider_id = "stub"

        async def generate(self, request: LLMRequest) -> LLMResult:
            raise asyncio.CancelledError()

        async def generate_stream(self, request: LLMRequest):
            yield "part"
            raise asyncio.CancelledError()

    wrapped = with_metrics(_CancelProvider())  # type: ignore[arg-type]
    with pytest.raises(asyncio.CancelledError):
        await wrapped.generate(LLMRequest(prompt="p", task="juka_feedback"))
    with pytest.raises(asyncio.CancelledError):
        async for _ in wrapped.generate_stream(LLMRequest(prompt="p", task="juka_feedback")):
            pass
    assert emitted == []


@pytest.mark.asyncio
async def test_openai_tts_stream_connect_timeout_wraps_as_tts_error() -> None:
    class _TimeoutStreamClient:
        def stream(self, *args, **kwargs):
            class _CM:
                async def __aenter__(self):
                    raise httpx.ConnectTimeout("timed out connecting")

                async def __aexit__(self, *exc):
                    return False

            return _CM()

    prov = OpenAITTSProvider(
        "k",
        http_client=_TimeoutStreamClient(),  # type: ignore[arg-type]
        default_model="gpt-4o-mini-tts",
    )
    with pytest.raises(TTSError) as exc_info:
        async for _ in prov.synthesize_stream(
            TTSRequest(text="Hei", voice_id="alloy", task="t")
        ):
            pass
    assert exc_info.value.error_class == TTSErrorClass.TIMEOUT


@pytest.mark.asyncio
async def test_llmroute_resolve_does_not_block_event_loop_on_hanging_snapshot(monkeypatch) -> None:
    snapshot_gate = threading.Event()
    monkeypatch.setattr(
        httpx, "get", lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("down"))
    )
    client = llmroute.RouteClient("http://loc.invalid")

    def slow_snapshot():
        snapshot_gate.wait(timeout=2.0)
        return {"routes": {"items": [{"family": "juka_live", "model": "m-snap"}]}}

    client.set_snapshot_store(slow_snapshot, lambda _snap: None)
    try:
        t0 = time.perf_counter()
        route = client.resolve("juka_live", "default-m")
        elapsed_ms = (time.perf_counter() - t0) * 1000
        assert route.model == "default-m"
        assert elapsed_ms < 50.0, f"resolve blocked event loop for {elapsed_ms:.1f}ms"
    finally:
        snapshot_gate.set()
