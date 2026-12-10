from __future__ import annotations

import httpx
import pytest

from kielo_shared.seam.tts.openai_provider import OpenAITTSProvider
from kielo_shared.seam.tts.types import Error as TTSError, ErrorClass as TTSErrorClass, Request as TTSRequest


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

