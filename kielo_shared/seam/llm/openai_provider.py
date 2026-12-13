"""OpenAI chat-completions provider for the Python LLM seam.

Wraps `openai.AsyncOpenAI.chat.completions.create` for callers
that prefer chat shape over the Gemini `generate_content` shape.
Mapping:

  ``Request.system_prompt`` -> role=system message
  ``Request.prompt`` / ``messages`` -> the user / chat turns
  ``Request.response_schema`` -> response_format json_schema, strict (the
      schema rewritten to strict mode by ``native_schema``); without a schema,
      ``response_mime_type="application/json"`` -> json_object
  ``Request.temperature``   -> passed through when non-None, except for
      reasoning models (o-series, gpt-5), which reject it
  ``Request.max_tokens``    -> max_completion_tokens
  ``Request.model``         -> required; no implicit default

A caller either injects an `AsyncOpenAI` client (so existing connection pool /
retries stay caller-side) or gives an ``api_key`` and the provider builds one.
With a ``family`` (kielo_shared.llmroute) the model and thinking effort resolve
through the llm route, calls are admitted under the family's budget and each
one is rolled up as usage like the Gemini and Anthropic providers.
"""

from __future__ import annotations

import time
from typing import Any, AsyncIterator, Optional

from kielo_shared import llmroute
from kielo_shared.llm.pricing import estimate_usd
from kielo_shared.llm.spend_guard import admit_paid_call, record_actual_usd
from kielo_shared.seam.llm.effort import openai_effort
from kielo_shared.seam.llm.schema import native_schema
from kielo_shared.seam.llm.types import (
    Error,
    ErrorClass,
    Request,
    Result,
    chat_turns,
    has_input,
)

_REASONING_PREFIXES = ("o1", "o3", "o4", "gpt-5")
DEFAULT_TIMEOUT_SECONDS = 60.0


def rejects_temperature(model: str) -> bool:
    """Reasoning models (o-series, gpt-5) only run at their default temperature."""
    name = (model or "").lower()
    return name.startswith(_REASONING_PREFIXES) and "chat" not in name


class OpenAIChatProvider:
    """Stateless beyond its client. One provider per process is plenty: the
    client itself owns the connection pool.
    """

    def __init__(
        self,
        client: Any = None,
        *,
        default_model: str = "",
        api_key: str = "",
        family: str = "",
        thinking_budget: int = llmroute.THINKING_DEFAULT,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._client = client
        self._api_key = api_key
        self._default_model = default_model
        self._family = family
        self._thinking_budget = thinking_budget
        self._timeout = timeout

    @property
    def provider_id(self) -> str:
        return f"openai-chat:{self._default_model}"

    def _resolve_client(self) -> Any:
        if self._client is not None:
            return self._client
        if not self._api_key:
            raise Error(
                ErrorClass.INVALID_REQUEST,
                RuntimeError("OpenAI client not configured"),
            )
        try:
            import openai  # type: ignore[import-not-found]
        except ImportError as exc:
            raise Error(ErrorClass.PROVIDER_ERROR, exc) from exc
        self._client = openai.AsyncOpenAI(
            api_key=self._api_key, timeout=self._timeout, max_retries=1
        )
        return self._client

    def _route(self, request: Request) -> "llmroute.Route":
        default = request.model or self._default_model
        if not self._family:
            return llmroute.Route(default, self._thinking_budget)
        pinned = (request.metadata or {}).get("resolved_route")
        if isinstance(pinned, llmroute.Route):
            return pinned
        key = (request.metadata or {}).get("route_key")
        return llmroute.resolve(
            self._family,
            default,
            self._thinking_budget,
            key=str(key) if key else None,
        )

    def _messages(self, request: Request) -> list[dict]:
        msgs: list[dict] = []
        if request.system_prompt:
            msgs.append({"role": "system", "content": request.system_prompt})
        msgs.extend(chat_turns(request))
        return msgs

    def _common_kwargs(
        self, request: Request, route: "llmroute.Route"
    ) -> dict[str, Any]:
        if not route.model:
            raise Error(
                ErrorClass.INVALID_REQUEST,
                RuntimeError("no OpenAI chat model: the llm route supplies it"),
            )
        kwargs: dict[str, Any] = {
            "model": route.model,
            "messages": self._messages(request),
        }
        if request.response_schema is not None:
            kwargs["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "response",
                    "strict": True,
                    "schema": native_schema(request.response_schema, all_required=True),
                },
            }
        elif request.response_mime_type == "application/json":
            kwargs["response_format"] = {"type": "json_object"}
        reasoning = rejects_temperature(route.model)
        if request.temperature is not None and not reasoning:
            kwargs["temperature"] = request.temperature
        if request.max_tokens:
            kwargs["max_completion_tokens"] = request.max_tokens
        effort = openai_effort(route.thinking_budget) if reasoning else None
        if effort:
            kwargs["reasoning_effort"] = effort
        return kwargs

    def _record(
        self,
        route: "llmroute.Route",
        usage: Any,
        started: float,
        failed: bool,
        outcome: str = "",
        task: str = "",
    ) -> None:
        if not self._family:
            return
        try:
            tin = int(getattr(usage, "prompt_tokens", 0) or 0)
            total_out = int(getattr(usage, "completion_tokens", 0) or 0)
            details = getattr(usage, "completion_tokens_details", None)
            think = int(getattr(details, "reasoning_tokens", 0) or 0)
            tout = max(total_out - think, 0)
            usd = estimate_usd(route.model, tin, tout, think)
            if not failed:
                record_actual_usd(usd, family=self._family)
            llmroute.record_call(
                self._family,
                route.model,
                input_tokens=tin,
                output_tokens=tout,
                thinking_tokens=think,
                usd=usd,
                latency_ms=(time.perf_counter() - started) * 1000,
                error=failed,
                outcome=outcome
                or (llmroute.OUTCOME_ERROR if failed else llmroute.OUTCOME_OK),
                fallback=bool(route.requested),
                variant=route.variant,
                requested=route.requested or route.model,
                task=task or None,
            )
        except Exception:
            pass

    async def generate(self, request: Request) -> Result:
        if not has_input(request):
            raise Error(
                ErrorClass.INVALID_REQUEST,
                RuntimeError("empty prompt"),
            )
        client = self._resolve_client()
        route = self._route(request)
        llmroute.note_input(
            route.model,
            request.system_prompt,
            request.prompt,
            request.messages,
            request.media,
        )
        kwargs = self._common_kwargs(request, route)

        admit_paid_call(
            getattr(request, "task", ""),
            provider=self.provider_id,
            family=self._family,
        )
        started = time.perf_counter()
        try:
            completion = await client.chat.completions.create(**kwargs)
        except Error:
            raise
        except Exception as exc:
            self._record(route, None, started, True, task=request.task)
            raise Error(_classify_openai_exception(exc), exc) from exc

        text = _extract_chat_text(completion)
        refusal = _extract_refusal(completion)
        outcome = llmroute.OUTCOME_OK
        if refusal:
            outcome = llmroute.OUTCOME_REFUSED
        elif not text:
            outcome = llmroute.OUTCOME_INVALID_OUTPUT
        self._record(
            route,
            getattr(completion, "usage", None),
            started,
            False,
            outcome=outcome,
            task=request.task,
        )
        if refusal:
            raise Error(
                ErrorClass.PROVIDER_ERROR,
                RuntimeError(f"{route.model} refused: {refusal}"),
            )
        if not text:
            raise Error(
                ErrorClass.EMPTY_RESPONSE,
                RuntimeError("openai chat returned empty content"),
            )
        return Result(
            raw_text=text,
            provider=self.provider_id,
            latency_ms=int((time.perf_counter() - started) * 1000),
        )

    async def generate_stream(self, request: Request) -> AsyncIterator[str]:
        """Stream chat-completion delta tokens. Yields the
        ``choices[0].delta.content`` strings as the upstream
        produces them. Wrap in `with_metrics(...)` so the per-call
        record fires when iteration completes.
        """
        if not has_input(request):
            raise Error(
                ErrorClass.INVALID_REQUEST,
                RuntimeError("empty prompt"),
            )
        client = self._resolve_client()
        route = self._route(request)
        llmroute.note_input(
            route.model,
            request.system_prompt,
            request.prompt,
            request.messages,
            request.media,
        )
        kwargs = self._common_kwargs(request, route)
        if self._family:
            kwargs["stream_options"] = {"include_usage": True}

        admit_paid_call(
            getattr(request, "task", ""),
            provider=self.provider_id,
            family=self._family,
        )
        started = time.perf_counter()
        usage: Any = None
        try:
            stream = await client.chat.completions.create(stream=True, **kwargs)
        except Error:
            raise
        except Exception as exc:
            self._record(route, None, started, True, task=request.task)
            raise Error(_classify_openai_exception(exc), exc) from exc

        try:
            async for chunk in stream:
                usage = getattr(chunk, "usage", None) or usage
                token = _extract_chat_delta_text(chunk)
                if token:
                    yield token
        except Error:
            raise
        except Exception as exc:
            self._record(route, usage, started, True, task=request.task)
            raise Error(_classify_openai_exception(exc), exc) from exc
        self._record(route, usage, started, False, task=request.task)


def _extract_refusal(completion: Any) -> str:
    choices = getattr(completion, "choices", None) or []
    msg = getattr(choices[0], "message", None) if choices else None
    return str(getattr(msg, "refusal", "") or "") if msg is not None else ""


def _extract_chat_text(completion: Any) -> Optional[str]:
    choices = getattr(completion, "choices", None) or []
    if not choices:
        return None
    msg = getattr(choices[0], "message", None)
    if msg is None:
        return None
    return getattr(msg, "content", None)


def _extract_chat_delta_text(chunk: Any) -> Optional[str]:
    choices = getattr(chunk, "choices", None) or []
    if not choices:
        return None
    delta = getattr(choices[0], "delta", None)
    if delta is None:
        return None
    return getattr(delta, "content", None)


def _classify_openai_exception(exc: BaseException) -> ErrorClass:
    """Map OpenAI SDK exceptions to a bounded ErrorClass. Matches
    on class name + message because the SDK's exception hierarchy
    moves between versions; substring matching keeps label
    vocabulary stable.
    """
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    if "timeout" in name or "timeout" in msg:
        return ErrorClass.TIMEOUT
    if "connect" in name or "connect" in msg or "dns" in msg:
        return ErrorClass.CONNECTION
    if "rate" in name or "rate limit" in msg or "429" in msg:
        return ErrorClass.SERVER_ERROR
    if "auth" in name or "unauthorized" in msg or "401" in msg or "403" in msg:
        return ErrorClass.CLIENT_ERROR
    if "5" in msg and ("server" in msg or "internal" in msg):
        return ErrorClass.SERVER_ERROR
    return ErrorClass.PROVIDER_ERROR
