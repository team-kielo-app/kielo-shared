"""A stored answer that fails the schema or the validator must not be served to
the retry: attempt 2 asks the model and overwrites the entry."""

from __future__ import annotations

import json

import pytest
from pydantic import BaseModel

from kielo_shared.llm import generate_and_validate
from kielo_shared.llm.cache import LLMCacheDecorator
from kielo_shared.llm.types import LLMRequest, LLMResult


class _Verdict(BaseModel):
    ok: bool


class _FakeRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, ex=None):
        self.store[key] = value


class _Provider:
    provider_id = "fake:model"

    def __init__(self, *answers: dict) -> None:
        self._answers = list(answers)
        self.calls = 0

    async def generate(self, request: LLMRequest) -> LLMResult:
        answer = self._answers[min(self.calls, len(self._answers) - 1)]
        self.calls += 1
        return LLMResult(
            text=json.dumps(answer), parsed=answer, provider=self.provider_id
        )


class _Registry:
    def __init__(self, provider) -> None:
        self._provider = provider

    def resolve(self, task: str):
        return self._provider


def _request(policy: str = "read_write") -> LLMRequest:
    return LLMRequest(
        system_prompt="s",
        user_prompt="u",
        task="t",
        response_schema=_Verdict,
        cache_policy=policy,
        cache_key="k",
    )


BAD = {"ok": "not a bool"}
GOOD = {"ok": True}


@pytest.mark.asyncio
async def test_retry_replaces_a_malformed_stored_answer():
    redis = _FakeRedis()
    await LLMCacheDecorator(_Provider(BAD), redis).generate(_request())
    provider = _Provider(GOOD)
    registry = _Registry(LLMCacheDecorator(provider, redis))

    assert await generate_and_validate(_request(), registry=registry) == _Verdict(
        ok=True
    )
    assert provider.calls == 1
    assert await generate_and_validate(_request(), registry=registry) == _Verdict(
        ok=True
    )
    assert provider.calls == 1, "the good answer replaced the bad one"


@pytest.mark.asyncio
async def test_retry_replaces_a_stored_answer_the_validator_rejects():
    redis = _FakeRedis()
    await LLMCacheDecorator(_Provider({"ok": False}), redis).generate(_request())
    provider = _Provider(GOOD)
    registry = _Registry(LLMCacheDecorator(provider, redis))

    parsed = await generate_and_validate(
        _request(), validator=lambda v: v.ok, registry=registry
    )
    assert parsed == _Verdict(ok=True)
    assert provider.calls == 1


@pytest.mark.asyncio
async def test_uncached_retry_stays_uncached():
    redis = _FakeRedis()
    provider = _Provider(BAD, GOOD)
    registry = _Registry(LLMCacheDecorator(provider, redis))

    assert await generate_and_validate(_request("none"), registry=registry) == _Verdict(
        ok=True
    )
    assert provider.calls == 2
    assert redis.store == {}
