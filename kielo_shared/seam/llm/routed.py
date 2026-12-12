"""One routed LLM client: any text family on Anthropic, Google or OpenAI by route config.

``routed_generate(family, prompt, ...)`` resolves the family's route through
``kielo_shared.llmroute`` (model, thinking budget, provider, canary) and
dispatches to the Gemini, Anthropic or OpenAI provider of this seam, so a model
change is a route change and no caller names an SDK. Neutralised per provider:

  structured output  a ``schema`` is enforced natively where the provider has it
                     (Anthropic ``output_config.format``, OpenAI strict
                     ``json_schema``; Gemini ``responseSchema`` only with
                     ``gemini_native_schema=True``, so an existing Gemini request
                     stays as it was), then every answer is validated against
                     the schema and repaired once by asking the model to fix it
  thinking           the route's Gemini token budget -> effort (``effort.py``)
  temperature        dropped where the model rejects it (Claude, OpenAI reasoning)
  safety settings    Gemini only: ``provider_options={"google": {"safety_settings": [...]}}``
  usage              recorded per provider under the family (llmroute rollup and
                     spend guard), also for a failed or refused call
  streaming          ``routed_stream``

Media parts (audio, video, images) are not carried: a call that sends them
stays on the Gemini SDK directly.
"""

from __future__ import annotations

import asyncio
import json
import threading
import weakref
from concurrent.futures import Future
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Awaitable, Callable, Optional, TypeVar

from kielo_shared import llmroute
from kielo_shared.seam.llm.anthropic_provider import (
    AnthropicChatProvider,
    strip_json_fence,
)
from kielo_shared.seam.llm.gemini_provider import GeminiSDKProvider
from kielo_shared.seam.llm.metrics import with_metrics
from kielo_shared.seam.llm.openai_provider import OpenAIChatProvider
from kielo_shared.seam.llm.schema import (
    extract_json,
    is_object_schema,
    validate,
    wrap_root,
)
from kielo_shared.seam.llm.types import Error, ErrorClass, Request

T = TypeVar("T")

REPAIR_PROMPT = (
    "Your previous answer did not match the required JSON schema:\n{errors}\n"
    "Reply again with only the corrected JSON value, nothing before or after it."
)
_MAX_REPAIR_ERRORS = 8


class SchemaMismatch(Error):
    """The answer is not JSON of the requested schema, also after one repair."""

    def __init__(self, errors: list[str], raw_text: str = "") -> None:
        super().__init__(ErrorClass.DECODE, ValueError("; ".join(errors[:3])))
        self.errors = errors
        self.raw_text = raw_text


@dataclass(frozen=True)
class RoutedResult:
    text: str
    provider: str
    model: str
    latency_ms: int
    data: Any = None
    repaired: bool = False
    route: Optional[llmroute.Route] = field(default=None, repr=False)


def provider_of(route: llmroute.Route, default_model: str = "") -> str:
    """The provider that serves a route (llmroute's PROVIDER_* names)."""
    return (
        route.provider
        or llmroute.infer_provider(route.model)
        or llmroute.infer_provider(default_model)
        or llmroute.PROVIDER_GOOGLE
    )


class RoutedClient:
    """Holds the keys, clients and providers of one process. ``metrics`` wraps
    each provider in the seam's Prometheus decorator. A client built
    from an API key is made once per event loop (an SDK client's connection
    pool belongs to the loop that opened it); an injected client is used as is.
    """

    def __init__(
        self,
        *,
        gemini_api_key: str = "",
        anthropic_api_key: str = "",
        openai_api_key: str = "",
        gemini_client: Any = None,
        anthropic_client: Any = None,
        openai_client: Any = None,
        gemini_http_timeout_ms: int = 0,
        anthropic_timeout: float = 60.0,
        anthropic_max_tokens: int = 16000,
        metrics: bool = False,
    ) -> None:
        self._keys = {
            llmroute.PROVIDER_GOOGLE: gemini_api_key,
            llmroute.PROVIDER_ANTHROPIC: anthropic_api_key,
            llmroute.PROVIDER_OPENAI: openai_api_key,
        }
        self._injected = {
            llmroute.PROVIDER_GOOGLE: gemini_client,
            llmroute.PROVIDER_ANTHROPIC: anthropic_client,
            llmroute.PROVIDER_OPENAI: openai_client,
        }
        self._gemini_http_timeout_ms = gemini_http_timeout_ms
        self._anthropic_timeout = anthropic_timeout
        self._anthropic_max_tokens = anthropic_max_tokens
        self._metrics = metrics
        self._providers: "weakref.WeakKeyDictionary[Any, dict[tuple[str, str], Any]]" = weakref.WeakKeyDictionary()
        self._shared: dict[tuple[str, str], Any] = {}

    def key(self, provider: str) -> str:
        return llmroute.provider_key(provider, self._keys)

    def _build(self, provider: str, family: str) -> Any:
        built = self._build_provider(provider, family)
        return with_metrics(built) if self._metrics else built

    def _build_provider(self, provider: str, family: str) -> Any:
        injected = self._injected.get(provider)
        key = self.key(provider)
        if provider == llmroute.PROVIDER_ANTHROPIC:
            return AnthropicChatProvider(
                key,
                client=injected,
                family=family,
                max_tokens=self._anthropic_max_tokens,
                timeout=self._anthropic_timeout,
            )
        if provider == llmroute.PROVIDER_OPENAI:
            return OpenAIChatProvider(injected, api_key=key, family=family)
        return GeminiSDKProvider(
            key,
            client=injected,
            family=family,
            http_timeout_ms=self._gemini_http_timeout_ms,
        )

    def provider(self, provider: str, family: str) -> Any:
        if self._injected.get(provider) is not None:
            cache = self._shared
        else:
            loop = asyncio.get_running_loop()
            cache = self._providers.setdefault(loop, {})
        entry = (provider, family)
        if entry not in cache:
            cache[entry] = self._build(provider, family)
        return cache[entry]


_default_client: Optional[RoutedClient] = None
_default_lock = threading.Lock()


def get_client() -> RoutedClient:
    """The process's client, keys from the environment."""
    global _default_client
    with _default_lock:
        if _default_client is None:
            _default_client = RoutedClient()
        return _default_client


def set_client(client: Optional[RoutedClient]) -> None:
    """Install the process's client (a service whose keys live in settings, or
    one with its own SDK clients); None goes back to the environment default."""
    global _default_client
    with _default_lock:
        _default_client = client


def _schema_dict(schema: Any) -> tuple[Optional[dict], Optional[type]]:
    if schema is None:
        return None, None
    if isinstance(schema, dict):
        return schema, None
    if hasattr(schema, "model_json_schema"):
        return schema.model_json_schema(), schema
    raise TypeError("schema must be a JSON-schema dict or a pydantic model class")


def _check(text: str, schema: dict, model: Optional[type]) -> tuple[Any, list[str]]:
    """The parsed answer and what is wrong with it. A pydantic class is the
    judge of its own schema (what the caller gets back is an instance)."""
    try:
        value = extract_json(text)
    except ValueError as exc:
        return None, [str(exc)]
    if model is not None:
        try:
            return model.model_validate(value), []  # type: ignore[attr-defined]
        except Exception as exc:  # pydantic.ValidationError
            return None, [str(exc)[:500]]
    return value, validate(value, schema)


def _build_request(
    *,
    provider: str,
    prompt: str,
    messages: Optional[list],
    system_prompt: str,
    schema: Optional[dict],
    wrapped: bool,
    route: llmroute.Route,
    temperature: Optional[float],
    max_tokens: Optional[int],
    task: str,
    route_key: Optional[str],
    provider_options: Optional[dict],
    response_mime_type: str,
    gemini_native_schema: bool,
) -> Request:
    google = provider == llmroute.PROVIDER_GOOGLE
    native = schema is not None and (not google or gemini_native_schema)
    send_schema = None
    if native and schema is not None:
        send_schema = schema if google or not wrapped else wrap_root(schema)
    mime = "application/json" if native else response_mime_type
    metadata: dict[str, Any] = {"resolved_route": route}
    if route_key:
        metadata["route_key"] = route_key
    return Request(
        prompt=prompt,
        task=task,
        model=route.model,
        system_prompt=system_prompt,
        response_mime_type=mime,
        response_schema=send_schema,
        temperature=temperature,
        metadata=metadata,
        messages=messages,
        max_tokens=max_tokens,
        provider_options=dict(provider_options or {}),
    )


async def routed_generate(
    family: str,
    prompt: str = "",
    *,
    default_model: str,
    default_thinking: int = llmroute.THINKING_DEFAULT,
    messages: Optional[list] = None,
    system_prompt: str = "",
    schema: Any = None,
    temperature: Optional[float] = None,
    max_tokens: Optional[int] = None,
    task: str = "",
    route_key: Optional[str] = None,
    provider_options: Optional[dict] = None,
    response_mime_type: str = "",
    gemini_native_schema: bool = False,
    repair: bool = True,
    client: Optional[RoutedClient] = None,
) -> RoutedResult:
    """One routed call. ``default_model`` is the compiled model the route falls
    back to. With ``schema`` (a JSON-schema dict or a pydantic model class) the
    answer is parsed and validated and ``data`` holds the value (a model
    instance for a pydantic class); a mismatch is repaired once, then raises
    ``SchemaMismatch``. ``messages`` are chat turns replacing ``prompt``.
    """
    if not prompt and not messages:
        raise Error(ErrorClass.INVALID_REQUEST, RuntimeError("empty prompt"))
    runner = client or get_client()
    schema_dict, model_cls = _schema_dict(schema)
    route = llmroute.resolve(family, default_model, default_thinking, key=route_key)
    provider = provider_of(route, default_model)
    wrapped = (
        schema_dict is not None
        and provider != llmroute.PROVIDER_GOOGLE
        and not is_object_schema(schema_dict)
    )
    driver = runner.provider(provider, family)

    def build(turns: Optional[list]) -> Request:
        return _build_request(
            provider=provider,
            prompt=prompt,
            messages=turns,
            system_prompt=system_prompt,
            schema=schema_dict,
            wrapped=wrapped,
            route=route,
            temperature=temperature,
            max_tokens=max_tokens,
            task=task,
            route_key=route_key,
            provider_options=provider_options,
            response_mime_type=response_mime_type,
            gemini_native_schema=gemini_native_schema,
        )

    result = await driver.generate(build(messages))
    text = result.raw_text
    latency = result.latency_ms
    if schema_dict is None:
        return RoutedResult(text, provider, route.model, latency, route=route)

    expected = wrap_root(schema_dict) if wrapped else schema_dict
    data, errors = _check(text, expected, model_cls if not wrapped else None)
    repaired = False
    if errors and repair:
        notes = "\n".join(f"- {e}" for e in errors[:_MAX_REPAIR_ERRORS])
        follow_up = [
            *(messages or [{"role": "user", "content": prompt}]),
            {"role": "assistant", "content": text},
            {"role": "user", "content": REPAIR_PROMPT.format(errors=notes)},
        ]
        again = await driver.generate(build(follow_up))
        latency += again.latency_ms
        text = again.raw_text
        data, errors = _check(text, expected, model_cls if not wrapped else None)
        repaired = not errors
    if errors:
        raise SchemaMismatch(errors, text)
    if wrapped:
        data = data["result"]
        text = json.dumps(data, ensure_ascii=False)
        if model_cls is not None:
            data = model_cls.model_validate(data)  # type: ignore[attr-defined]
    else:
        text = strip_json_fence(text)
    return RoutedResult(text, provider, route.model, latency, data, repaired, route)


async def routed_stream(
    family: str,
    prompt: str = "",
    *,
    default_model: str,
    default_thinking: int = llmroute.THINKING_DEFAULT,
    messages: Optional[list] = None,
    system_prompt: str = "",
    temperature: Optional[float] = None,
    max_tokens: Optional[int] = None,
    task: str = "",
    route_key: Optional[str] = None,
    provider_options: Optional[dict] = None,
    client: Optional[RoutedClient] = None,
) -> AsyncIterator[str]:
    """Text deltas of one routed call, on whichever provider the route names."""
    if not prompt and not messages:
        raise Error(ErrorClass.INVALID_REQUEST, RuntimeError("empty prompt"))
    runner = client or get_client()
    route = llmroute.resolve(family, default_model, default_thinking, key=route_key)
    provider = provider_of(route, default_model)
    driver = runner.provider(provider, family)
    request = _build_request(
        provider=provider,
        prompt=prompt,
        messages=messages,
        system_prompt=system_prompt,
        schema=None,
        wrapped=False,
        route=route,
        temperature=temperature,
        max_tokens=max_tokens,
        task=task,
        route_key=route_key,
        provider_options=provider_options,
        response_mime_type="",
        gemini_native_schema=False,
    )
    async for token in driver.generate_stream(request):
        yield token


class _BackgroundLoop:
    """One event loop on a daemon thread, for sync callers: the SDK clients it
    builds keep one loop for the life of the process."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, daemon=True, name="routed-llm-loop"
        )
        self._thread.start()

    def run(self, make: Callable[[], Awaitable[T]]) -> T:
        async def go() -> T:
            return await make()

        future: Future[T] = asyncio.run_coroutine_threadsafe(go(), self._loop)
        return future.result()


_background: Optional[_BackgroundLoop] = None


def _loop() -> _BackgroundLoop:
    global _background
    with _default_lock:
        if _background is None:
            _background = _BackgroundLoop()
        return _background


def routed_generate_sync(family: str, prompt: str = "", **kwargs: Any) -> RoutedResult:
    """``routed_generate`` for sync code (a worker thread, a CLI). Runs on a
    process-wide background loop, so it is safe to call from any thread, also
    one that has its own running loop."""
    return _loop().run(lambda: routed_generate(family, prompt, **kwargs))
