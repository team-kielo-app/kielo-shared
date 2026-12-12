"""Gemini provider via `google.genai` Python SDK.

Wraps `client.aio.models.generate_content(...)`. Caller passes
`response_mime_type` / `response_schema` / `temperature` via the
seam Request; the provider builds the SDK config object and
returns the response text. Stateless beyond the API key.
"""

from __future__ import annotations

import time
from typing import Any, AsyncIterator, Optional

from kielo_shared import llmroute
from kielo_shared.llm.pricing import estimate_usd
from kielo_shared.llm.spend_guard import admit_paid_call, record_actual_usd
from kielo_shared.seam.llm.types import (
    Error,
    ErrorClass,
    Request,
    Result,
    chat_turns,
    has_input,
)


_DEFAULT_MODEL = llmroute.DEFAULT_GEMINI_MODEL


class GeminiSDKProvider:
    """Constructs a `google.genai.Client` lazily and delegates to
    its async `models.generate_content`. Caller is responsible for
    holding ONE provider per process (the genai client is heavy);
    metrics decorator passes through unchanged.
    """

    def __init__(
        self,
        api_key: str,
        *,
        client: Optional[Any] = None,
        default_model: str = _DEFAULT_MODEL,
        family: str = "",
        http_timeout_ms: int = 0,
    ) -> None:
        """``family`` (kielo_shared.llmroute) puts the provider under the AI-models
        control plane: the model and thinking budget resolve through llmroute
        (the request's model / default_model is the fail-open default), calls are
        admitted under the family's budget and each one is rolled up as usage.
        """
        self._api_key = api_key
        self._client = client
        self._default_model = default_model
        self._family = family
        self._http_timeout_ms = http_timeout_ms

    def _route(self, request: Request) -> "llmroute.Route":
        default = request.model or self._default_model
        if not self._family:
            return llmroute.Route(default)
        pinned = (request.metadata or {}).get("resolved_route")
        if isinstance(pinned, llmroute.Route):
            return pinned
        # A stable key (request.metadata["route_key"]: deck, learner or item id)
        # keeps one unit on one model while the family runs a canary.
        key = (request.metadata or {}).get("route_key")
        if key:
            return llmroute.resolve(self._family, default, key=str(key))
        return llmroute.resolve(self._family, default)

    def _config(self, request: Request, thinking_budget: int) -> Any:
        config = self._build_config(request)
        if thinking_budget < 0:
            return config
        try:
            from google.genai import types as _genai_types  # type: ignore[import-not-found]
        except Exception as exc:
            raise Error(ErrorClass.PROVIDER_ERROR, exc) from exc
        if config is None:
            config = _genai_types.GenerateContentConfig()
        config.thinking_config = _genai_types.ThinkingConfig(
            thinking_budget=thinking_budget
        )
        return config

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
            model = route.model
            tin = int(getattr(usage, "prompt_token_count", 0) or 0)
            tout = int(getattr(usage, "candidates_token_count", 0) or 0)
            think = int(getattr(usage, "thoughts_token_count", 0) or 0)
            usd = estimate_usd(model, tin, tout, think)
            if not failed:
                record_actual_usd(usd, family=self._family)
            llmroute.record_call(
                self._family,
                model,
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
                requested=route.requested or model,
                task=task or None,
            )
        except Exception:
            pass

    @property
    def provider_id(self) -> str:
        return f"gemini-sdk:{self._default_model}"

    def _resolve_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            from google import genai  # type: ignore[import-not-found]
        except Exception as exc:
            raise Error(ErrorClass.PROVIDER_ERROR, exc) from exc
        if not self._api_key:
            raise Error(
                ErrorClass.INVALID_REQUEST,
                RuntimeError("Gemini API key not configured"),
            )
        try:
            if self._http_timeout_ms:
                from google.genai import types as _genai_types  # type: ignore[import-not-found]

                self._client = genai.Client(
                    api_key=self._api_key,
                    http_options=_genai_types.HttpOptions(
                        timeout=self._http_timeout_ms
                    ),
                )
            else:
                self._client = genai.Client(api_key=self._api_key)
        except Exception as exc:
            raise Error(ErrorClass.PROVIDER_ERROR, exc) from exc
        return self._client

    def _build_config(self, request: Request) -> Any:
        try:
            from google.genai import types as _genai_types  # type: ignore[import-not-found]
        except Exception as exc:
            raise Error(ErrorClass.PROVIDER_ERROR, exc) from exc

        config_kwargs: dict[str, Any] = {}
        if request.response_mime_type:
            config_kwargs["response_mime_type"] = request.response_mime_type
        if request.response_schema is not None:
            config_kwargs["response_schema"] = request.response_schema
        if request.temperature is not None:
            config_kwargs["temperature"] = request.temperature
        if request.system_prompt:
            config_kwargs["system_instruction"] = request.system_prompt
        if request.max_tokens:
            config_kwargs["max_output_tokens"] = request.max_tokens
        options = (request.provider_options or {}).get("google") or {}
        safety = options.get("safety_settings")
        if safety:
            config_kwargs["safety_settings"] = [
                _genai_types.SafetySetting(**item) if isinstance(item, dict) else item
                for item in safety
            ]

        if not config_kwargs:
            return None
        return _genai_types.GenerateContentConfig(**config_kwargs)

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
        config = self._config(request, route.thinking_budget)
        model = route.model

        admit_paid_call(
            getattr(request, "task", ""),
            provider=self.provider_id,
            family=self._family,
        )
        started = time.perf_counter()
        try:
            response = await client.aio.models.generate_content(
                model=model,
                contents=_contents(request),
                config=config,
            )
        except Error:
            raise
        except Exception as exc:
            self._record(route, None, started, True, task=request.task)
            raise Error(_classify_genai_exception(exc), exc) from exc

        text = getattr(response, "text", None)
        self._record(
            route,
            getattr(response, "usage_metadata", None),
            started,
            False,
            outcome="" if text else llmroute.OUTCOME_INVALID_OUTPUT,
            task=request.task,
        )
        if not text:
            raise Error(
                ErrorClass.EMPTY_RESPONSE,
                RuntimeError("gemini sdk returned empty text"),
            )
        return Result(
            raw_text=str(text),
            provider=self.provider_id,
            latency_ms=int((time.perf_counter() - started) * 1000),
        )

    async def generate_stream(self, request: Request) -> AsyncIterator[str]:
        """Stream text tokens via the genai SDK's
        `generate_content_stream`. Yields raw text chunks as the
        upstream produces them. Status / transport errors raise the
        same `Error` taxonomy as one-shot `generate`.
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
        config = self._config(request, route.thinking_budget)
        model = route.model

        admit_paid_call(
            getattr(request, "task", ""),
            provider=self.provider_id,
            family=self._family,
        )
        started = time.perf_counter()
        usage: Any = None
        try:
            async_stream = await client.aio.models.generate_content_stream(
                model=model,
                contents=_contents(request),
                config=config,
            )
        except Error:
            raise
        except Exception as exc:
            self._record(route, None, started, True, task=request.task)
            raise Error(_classify_genai_exception(exc), exc) from exc

        try:
            async for chunk in async_stream:
                usage = getattr(chunk, "usage_metadata", None) or usage
                text = getattr(chunk, "text", None)
                if text:
                    yield str(text)
        except Error:
            raise
        except Exception as exc:
            self._record(route, usage, started, True, task=request.task)
            raise Error(_classify_genai_exception(exc), exc) from exc
        self._record(route, usage, started, False, task=request.task)


def _contents(request: Request) -> Any:
    """The prompt as is, or the chat turns as genai Content dicts (media first,
    then the prompt, when the request carries binary input)."""
    if request.media:
        parts: list[Any] = [
            {"inline_data": {"mime_type": m["mime_type"], "data": m["data"]}}
            for m in request.media
        ]
        if request.prompt:
            parts.append({"text": request.prompt})
        return [{"role": "user", "parts": parts}]
    if not request.messages:
        return request.prompt
    return [
        {
            "role": "model" if turn.get("role") == "assistant" else "user",
            "parts": [{"text": str(turn.get("content", ""))}],
        }
        for turn in chat_turns(request)
    ]


def _classify_genai_exception(exc: BaseException) -> ErrorClass:
    """Map a `google.genai`-raised exception to a bounded
    ErrorClass. The SDK doesn't expose a stable type hierarchy; we
    match on the exception class name so dependency churn doesn't
    break label vocabulary."""
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    if "timeout" in name or "timeout" in msg or "deadline" in msg:
        return ErrorClass.TIMEOUT
    if "connection" in name or "connection" in msg or "resolve" in msg:
        return ErrorClass.CONNECTION
    if "permission" in msg or "unauthorized" in msg or "401" in msg or "403" in msg:
        return ErrorClass.CLIENT_ERROR
    if "5" in msg and ("server" in msg or "internal" in msg):
        return ErrorClass.SERVER_ERROR
    return ErrorClass.PROVIDER_ERROR
