"""LLMCacheDecorator keys on the resolved model and the system prompt, reads the
pre-change key for the same model, skips canary writes and honours a validator."""
from __future__ import annotations

import json

import pytest

from kielo_shared.llm.cache import LLMCacheDecorator, _derive_cache_key
from kielo_shared.llm.types import LLMRequest, LLMResult


class _Redis:
    def __init__(self):
        self.store: dict[str, str] = {}
        self.sets: list[str] = []

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, ex=None):
        self.store[key] = value
        self.sets.append(key)

    async def delete(self, key):
        self.store.pop(key, None)


class _Provider:
    provider_id = "gemini:m@x"

    def __init__(self, text="fresh"):
        self.text = text
        self.calls = 0

    async def generate(self, request):
        self.calls += 1
        return LLMResult(text=self.text, provider=self.provider_id)


def _req(system="s", validator=None):
    return LLMRequest(
        system_prompt=system,
        user_prompt="u",
        task="t",
        prompt_version="v1",
        cache_policy="read_write",
        cache_key="k",
        cache_validator=validator,
    )


def _legacy_key(req):
    return f"llm:gemini:m@x:t:v1:{_derive_cache_key(req)}"


@pytest.mark.asyncio
async def test_other_model_does_not_share_an_entry():
    redis, provider = _Redis(), _Provider()
    model = {"m": "model-a"}
    cache = LLMCacheDecorator(provider, redis, model_of=lambda r: model["m"])
    await cache.generate(_req())
    await cache.generate(_req())
    assert provider.calls == 1
    model["m"] = "model-b"
    await cache.generate(_req())
    assert provider.calls == 2


@pytest.mark.asyncio
async def test_changed_system_prompt_misses_under_an_explicit_key():
    redis, provider = _Redis(), _Provider()
    cache = LLMCacheDecorator(provider, redis)
    await cache.generate(_req("one"))
    await cache.generate(_req("two"))
    assert provider.calls == 2


@pytest.mark.asyncio
async def test_legacy_entry_is_served_and_copied_for_the_same_model():
    redis, provider = _Redis(), _Provider()
    req = _req()
    redis.store[_legacy_key(req)] = json.dumps({"text": "old", "parsed": None})
    cache = LLMCacheDecorator(
        provider, redis, model_of=lambda r: "model-a", legacy_model="model-a"
    )
    first = await cache.generate(req)
    assert (first.text, first.cached, provider.calls) == ("old", True, 0)
    assert len(redis.sets) == 1
    redis.store.pop(_legacy_key(req))
    second = await cache.generate(req)
    assert (second.text, provider.calls) == ("old", 0)


@pytest.mark.asyncio
async def test_legacy_entry_is_not_read_for_another_model():
    redis, provider = _Redis(), _Provider()
    req = _req()
    redis.store[_legacy_key(req)] = json.dumps({"text": "old", "parsed": None})
    cache = LLMCacheDecorator(
        provider, redis, model_of=lambda r: "model-b", legacy_model="model-a"
    )
    assert (await cache.generate(req)).text == "fresh"
    assert provider.calls == 1


@pytest.mark.asyncio
async def test_legacy_read_off_ignores_old_entries():
    redis, provider = _Redis(), _Provider()
    req = _req()
    redis.store[_legacy_key(req)] = json.dumps({"text": "old", "parsed": None})
    cache = LLMCacheDecorator(provider, redis, legacy_read=False)
    assert (await cache.generate(req)).text == "fresh"


@pytest.mark.asyncio
async def test_candidate_answers_are_not_written():
    redis, provider = _Redis(), _Provider()
    cache = LLMCacheDecorator(provider, redis, served_variant=lambda: "candidate")
    await cache.generate(_req())
    assert redis.sets == []
    cache = LLMCacheDecorator(provider, redis, served_variant=lambda: "route")
    await cache.generate(_req())
    assert len(redis.sets) == 1


@pytest.mark.asyncio
async def test_rejected_answer_is_not_written_and_a_bad_hit_is_dropped():
    redis, provider = _Redis(), _Provider("bad")
    cache = LLMCacheDecorator(provider, redis)
    verdict = {"ok": False}
    req = _req(validator=lambda result: verdict["ok"])
    await cache.generate(req)
    assert redis.sets == []
    verdict["ok"] = True
    await cache.generate(req)
    assert len(redis.sets) == 1
    verdict["ok"] = False
    await cache.generate(req)
    assert provider.calls == 3
    assert redis.store == {}
    await cache.invalidate(req)
