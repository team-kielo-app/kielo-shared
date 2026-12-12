"""kielo_shared.seam.llm — Python LLM seam.

Mirror of `kielo-shared/seam/llm/` (Go). Phase D+3 vertical slice
covers Gemini via the `google.genai` SDK; OpenAI chat and Anthropic
(Claude, optional `anthropic` extra) providers sit beside it. Same
scope discipline as the TTS/STT seams — providers do ONE thing: turn a
prompt into raw text. Caching, retry, validation stay in the caller.

Distinct from `kielo_shared.llm` (the older registry-based engine
seam). The `kielo_shared.llm` package owns OpenAI + complex
decorator stack; this `kielo_shared.seam.llm` package owns Go-style
narrow factory providers.

Caller shape::

    from kielo_shared.seam.llm import (
        GeminiSDKProvider, Request, with_metrics,
    )

    provider = with_metrics(GeminiSDKProvider(api_key=k))
    result = await provider.generate(Request(
        prompt="...",
        model="gemini-3.1-flash-lite",
        response_mime_type="application/json",
        task="convo_hint_engine",
    ))
"""

from __future__ import annotations

from kielo_shared.seam.llm.types import (
    Error,
    ErrorClass,
    Provider,
    Request,
    Result,
    StreamingProvider,
    class_of,
)
from kielo_shared.seam.llm.anthropic_provider import (
    AnthropicChatProvider,
    ProviderStopped,
    ProviderUnavailable,
    claude_effort,
    strip_json_fence,
)
from kielo_shared.seam.llm.gemini_provider import GeminiSDKProvider
from kielo_shared.seam.llm.openai_provider import OpenAIChatProvider
from kielo_shared.seam.llm.effort import openai_effort
from kielo_shared.seam.llm.metrics import MetricsDecorator, with_metrics
from kielo_shared.seam.llm.routed import (
    RoutedClient,
    RoutedResult,
    SchemaMismatch,
    get_client,
    routed_generate,
    routed_generate_sync,
    routed_stream,
    set_client,
)


__all__ = [
    "AnthropicChatProvider",
    "Error",
    "ErrorClass",
    "GeminiSDKProvider",
    "MetricsDecorator",
    "OpenAIChatProvider",
    "Provider",
    "ProviderStopped",
    "ProviderUnavailable",
    "Request",
    "Result",
    "RoutedClient",
    "RoutedResult",
    "SchemaMismatch",
    "StreamingProvider",
    "class_of",
    "claude_effort",
    "get_client",
    "openai_effort",
    "routed_generate",
    "routed_generate_sync",
    "routed_stream",
    "set_client",
    "strip_json_fence",
    "with_metrics",
]
