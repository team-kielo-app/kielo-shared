from __future__ import annotations

import asyncio

import pytest

from kielo_shared.seam.llm import (
    Request as LLMRequest,
    Result as LLMResult,
    with_metrics,
)
from kielo_shared.seam.llm import metrics as llm_metrics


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

