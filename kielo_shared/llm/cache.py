"""LLMCacheDecorator — opt-in via cache_policy.

Default cache_policy is "none". The decorator MUST NOT cache or read
unless the caller has explicitly set policy="read_write". This is the
critical scope correction over the localization-cache decorator: general
LLM calls are not always deterministic.

Cache key recipe:
    llm:{provider_id}:{task}:{prompt_version}:{key}:{model}:{prompt_fp}

Where `key` is `request.cache_key` if set, else
`sha256(system_prompt|user_prompt|stable_json(variables)|response_schema_str)[:32]`,
`model` is the model the call resolves to (see `model_of`; empty when the
decorator has no resolver) and `prompt_fp` is a hash of the prompt_version and
the system prompt, so a changed prompt or a route moved to another model never
serves the old model's or the old prompt's answer, even under an explicit key.

Entries written before the model and prompt hash joined the key sit under
`llm:{provider_id}:{task}:{prompt_version}:{key}`. While `legacy_read` is on,
a miss on the new key is retried on the legacy key, but only when the call
resolves to `legacy_model` (the model those entries were written by); a hit is
served and copied to the new key, so the cache refills from its own reads
instead of from the provider. Turn `legacy_read` off once the TTL has passed.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Callable, Protocol

from kielo_shared.llm.provider import LLMProvider
from kielo_shared.llm.types import LLMRequest, LLMResult


logger = logging.getLogger(__name__)


class RedisAsyncClient(Protocol):
    async def get(self, key: str) -> Any: ...

    async def set(self, key: str, value: str, ex: int | None = None) -> Any: ...


ModelOf = Callable[[LLMRequest], str]
ServedVariant = Callable[[], str]
VARIANT_CANDIDATE = "candidate"


def _prompt_fingerprint(request: LLMRequest) -> str:
    raw = f"{request.prompt_version}\x00{request.system_prompt}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _model_slug(model: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in model)[:64]


def _stable_json(value: Any) -> str:
    """JSON-encode with sorted keys + minimal separators so the same dict
    always serializes byte-for-byte identical."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    except Exception:
        return repr(value)


def _derive_cache_key(request: LLMRequest) -> str:
    # Phase D+2.1: ALWAYS sha256 the key, even when the caller provided
    # an explicit `cache_key`. Reasons:
    #   * Bounded Redis key length (some explicit keys today carry full
    #     prompts / glosses → unbounded growth).
    #   * Privacy: raw user content stops leaking into Redis SCAN /
    #     ops dashboards via the key namespace.
    #   * Parity with the Go mirror's `CacheKey` recipe.
    if request.cache_key:
        return hashlib.sha256(request.cache_key.encode("utf-8")).hexdigest()[:32]
    parts = [
        request.system_prompt,
        request.user_prompt,
        _stable_json(request.variables),
        _stable_json(request.response_schema),
    ]
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()[:32]


# A degenerate-but-non-empty response ("[]", "{}", "null") is a failed
# generation wearing valid JSON. Caching one turns a single bad sample into a
# poisoned key: every retry inside the TTL is an instant hit on the same
# garbage, and because failed items stay in their caller's retry pool while
# successes leave it, the pool self-selects for poisoned keys. Prod
# kielolearn-engine ran grammar-example enrichment at failed=10/10 nightly for
# weeks this way (2026-09-02 diagnosis). Misses are cheap; never cache these.
_DEGENERATE_TEXTS = frozenset({"[]", "{}", "null", "none", '""', "''"})


def _cacheable_text(text: str | None, *, degenerate_ok: bool = False) -> bool:
    """`degenerate_ok` is the per-request escape for tasks where a
    degenerate value IS a valid result (e.g. extraction that legitimately
    finds nothing): pass metadata={"cache_degenerate_ok": True} on the
    LLMRequest. Empty/whitespace text is never cacheable."""
    stripped = (text or "").strip()
    if not stripped:
        return False
    if degenerate_ok:
        return True
    return stripped.lower() not in _DEGENERATE_TEXTS


class LLMCacheDecorator:
    """Read-through cache. Fully bypassed when cache_policy != 'read_write'.

    The cached value stores `text` and the JSON-serialized `parsed` payload
    (when the original result had one). `provider` / `latency_ms` /
    `correlation_id` are recomputed for the current request — never served
    stale.
    """

    def __init__(
        self,
        inner: LLMProvider,
        redis: RedisAsyncClient | None,
        *,
        ttl_sec: int = 7 * 24 * 3600,
        key_prefix: str | None = None,
        model_of: ModelOf | None = None,
        served_variant: ServedVariant | None = None,
        legacy_read: bool = True,
        legacy_model: str = "",
    ) -> None:
        """`model_of(request)` names the model the call resolves to;
        `served_variant()` is read after the provider call and says which route
        variant ran it: a "candidate" (canary) answer is never written, so it
        cannot be served to the family's own route. `legacy_read` and
        `legacy_model` drive the fallback read described in the module doc."""
        self._inner = inner
        self._redis = redis
        self._ttl = ttl_sec
        self._prefix = key_prefix
        self._model_of = model_of
        self._served_variant = served_variant
        self._legacy_read = legacy_read
        self._legacy_model = legacy_model

    @property
    def provider_id(self) -> str:
        return self._inner.provider_id

    async def generate(self, request: LLMRequest) -> LLMResult:
        # OPT-IN gate: cache only when caller asked. The default is "none"
        # so personalized / session-state-bearing prompts pass through to
        # the inner provider unaltered.
        if request.cache_policy != "read_write" or self._redis is None:
            return await self._inner.generate(request)

        key = self._maybe_prefix(self._build_key(request))
        cached = await self._safe_get(key)
        legacy_key = self._legacy_key_for(request)
        if cached is None and legacy_key is not None:
            cached = await self._safe_get(legacy_key)
            if cached is not None and self._usable(cached, request):
                await self._safe_set(key, cached)
        if cached is not None:
            hit = self._hit(cached, request)
            if hit is not None:
                return hit
            await self.invalidate(request)

        result = await self._inner.generate(request)
        if self._served_variant is not None and self._served_variant() == (
            VARIANT_CANDIDATE
        ):
            return result
        degenerate_ok = bool(
            (getattr(request, "metadata", None) or {}).get("cache_degenerate_ok")
        )
        if (
            _cacheable_text(result.text, degenerate_ok=degenerate_ok)
            and result.provider != "passthrough"
            and self._valid(request, result)
        ):
            await self._safe_set(
                key,
                json.dumps(
                    {"text": result.text, "parsed": _serialize_parsed(result.parsed)}
                ),
            )
        return result

    async def invalidate(self, request: LLMRequest) -> None:
        """Drop the entry a call with `request` would be served from, under the
        new key and the legacy one. For a caller whose validation rejected a
        served answer."""
        if self._redis is None:
            return
        keys = [
            self._maybe_prefix(self._build_key(request)),
            self._legacy_key_for(request),
        ]
        for key in keys:
            if key is None:
                continue
            try:
                await self._redis.delete(key)  # type: ignore[attr-defined]
            except Exception as exc:
                logger.debug("LLMCacheDecorator DEL failed key=%s: %s", key, exc)

    def _valid(self, request: LLMRequest, result: LLMResult) -> bool:
        validator = getattr(request, "cache_validator", None)
        if validator is None:
            return True
        try:
            return bool(validator(result))
        except Exception as exc:
            logger.debug("LLMCacheDecorator validator failed: %s", exc)
            return False

    def _hit(self, cached: str, request: LLMRequest) -> LLMResult | None:
        try:
            payload = json.loads(cached)
        except (TypeError, ValueError):
            return None
        if not (isinstance(payload, dict) and isinstance(payload.get("text"), str)):
            return None
        # Schemaful callers (Phase D+1) ship Pydantic classes via
        # `request.response_schema`. On cache hit the stored `parsed`
        # is JSON-friendly (dict / list / scalar). Rehydrate to a
        # Pydantic instance so schemaful callers keep typed access
        # without re-checking `isinstance(parsed, dict)`. Failure
        # falls through to the dict so the cache layer never makes
        # a hit worse than a miss.
        rehydrated = _maybe_rehydrate_parsed(
            request.response_schema, payload.get("parsed")
        )
        result = LLMResult(
            text=payload["text"],
            parsed=rehydrated,
            provider=self._inner.provider_id,
            cached=True,
            latency_ms=0,
            correlation_id="",
            metadata={"cache": "hit", "task": request.task},
        )
        return result if self._valid(request, result) else None

    def _usable(self, cached: str, request: LLMRequest) -> bool:
        return self._hit(cached, request) is not None

    # ──────────────────────────── helpers ────────────────────────────────

    def _model(self, request: LLMRequest) -> str:
        if self._model_of is None:
            return ""
        try:
            return str(self._model_of(request) or "")
        except Exception as exc:
            logger.debug("LLMCacheDecorator model_of failed: %s", exc)
            return ""

    def _legacy_base(self, request: LLMRequest) -> str:
        derived = _derive_cache_key(request)
        return f"llm:{self._inner.provider_id}:{request.task}:{request.prompt_version}:{derived}"

    def _build_key(self, request: LLMRequest) -> str:
        return (
            f"{self._legacy_base(request)}:"
            f"{_model_slug(self._model(request))}:{_prompt_fingerprint(request)}"
        )

    def _legacy_key_for(self, request: LLMRequest) -> str | None:
        if not self._legacy_read:
            return None
        if self._model(request) != self._legacy_model:
            return None
        return self._maybe_prefix(self._legacy_base(request))

    def _maybe_prefix(self, key: str) -> str:
        return f"{self._prefix}:{key}" if self._prefix else key

    async def _safe_get(self, key: str) -> str | None:
        try:
            value = await self._redis.get(key)  # type: ignore[union-attr]
        except Exception as exc:
            logger.debug("LLMCacheDecorator GET failed key=%s: %s", key, exc)
            return None
        if value is None:
            return None
        if isinstance(value, bytes):
            try:
                return value.decode("utf-8")
            except UnicodeDecodeError:
                return None
        if isinstance(value, str):
            return value
        return None

    async def _safe_set(self, key: str, payload: str) -> None:
        try:
            await self._redis.set(key, payload, ex=self._ttl)  # type: ignore[union-attr]
        except Exception as exc:
            logger.debug("LLMCacheDecorator SET failed key=%s: %s", key, exc)


def _maybe_rehydrate_parsed(schema: Any, payload: Any) -> Any:
    """Rebuild a Pydantic instance from a JSON-friendly cache payload.

    Returns the original payload (dict / list / scalar / None) when:
      * `schema` isn't a class we can instantiate.
      * `payload` is already None / not a dict.
      * Pydantic validation fails.

    The cache layer must never make a hit worse than a miss — falling
    back to the raw dict keeps the result consumable.
    """
    if payload is None:
        return None
    schema_class = _resolve_schema_class(schema)
    if schema_class is None:
        return payload
    if not isinstance(payload, dict):
        return payload
    # Pydantic v2: model_validate. Fall back to direct instantiation
    # when the class is plain (non-Pydantic) so non-Pydantic schemas
    # still degrade gracefully.
    validate = getattr(schema_class, "model_validate", None)
    if callable(validate):
        try:
            return validate(payload)
        except Exception:
            return payload
    try:
        return schema_class(**payload)
    except Exception:
        return payload


def _resolve_schema_class(schema: Any) -> type | None:
    """Mirror of `openai_provider._resolve_schema_class` so the cache layer
    doesn't import a sibling module just for one helper."""
    if schema is None:
        return None
    if isinstance(schema, type):
        return schema
    if isinstance(schema, dict):
        candidate = schema.get("__pydantic__")
        if isinstance(candidate, type):
            return candidate
    return None


def _serialize_parsed(parsed: Any) -> Any:
    """Best-effort make `parsed` JSON-friendly for cache write."""
    if parsed is None:
        return None
    if isinstance(parsed, (str, int, float, bool, list, dict)):
        return parsed
    # Pydantic BaseModel — duck-type rather than import.
    dump = getattr(parsed, "model_dump", None)
    if callable(dump):
        try:
            return dump(mode="json")
        except Exception:
            return None
    return None


__all__ = ["LLMCacheDecorator", "RedisAsyncClient"]
