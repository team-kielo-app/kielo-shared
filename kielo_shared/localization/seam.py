"""Seam — high-level translation entry point per ADR-007.

Mirrors the Go `kielo-shared/localization.Seam` so Python services
(engine, ingest, processor, communications, content) and Go services
(mobile-bff, user-service, convo-orchestrator, content-service) share
identical resolution semantics.

The Seam sits above the existing decorator stack (cache + metrics +
fallback + routing + provider). Callers no longer plug into the
decorator chain directly — they hand the Seam a SourceRef and a target
locale and get back a string. The Seam handles:

  * English passthrough (target=en or target empty → return SourceText)
  * Admin-override lookup (localization.translations rows with
    status='approved'|'override' win over machine translations)
  * Persisted-translation read (optional PersistedStore: the
    status='machine' row an earlier provider call wrote through the
    TranslationPersister; read after a cache miss, before the provider,
    so a translation that exists is never re-bought from the LLM)
  * Source-version-pinned cache keys (author edit bumps version,
    making stale translations unreachable instead of leaking)
  * Single-flight on cache miss (one in-flight provider call per key
    even when many requests pile on simultaneously)
  * Stale-while-revalidate (returns the cached value past freshTTL +
    kicks off a background refresh; only returns "miss" past total TTL)
  * Telemetry on every call labeled by namespace, target_locale, and
    the resolution path that served the value

Telemetry source labels (stable, dashboarded):

  * "english_passthrough" — target empty / "en" / source text empty
  * "override"            — served from OverrideStore.lookup
  * "cache_hit"           — fresh cache hit
  * "cache_swr"           — stale cache hit, background refresh kicked off
  * "persisted"           — served from PersistedStore (machine row), cache refilled
  * "cache_miss_share"    — single-flight share of an in-flight provider call
  * "provider_call"       — provider invoked, value cached
  * "provider_error"      — provider unavailable / errored / returned empty
  * "guard_rejection_cache_hit" — recent deterministic guard rejection;
    source fallback served without calling the provider again
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import logging
from typing import Iterable, Protocol, runtime_checkable

from kielo_shared.observability.external_api import external_api_failure_emit
from kielo_shared.localization.budget import (
    BudgetKind as _BudgetKind,
    record_budget as _record_budget,
)
from kielo_shared.localization.registry import LocalizationRegistry
from kielo_shared.localization.routing import TIER_A_LOCALE
from kielo_shared.localization.types import (
    TranslationItem,
    TranslationResult,
    TranslationRole,
    is_prose,
    is_source_echo,
)

logger = logging.getLogger(__name__)


_GUARD_REJECTION_SENTINEL = "\x00kielo:guard_rejected"


def _passthrough_tag(result: TranslationResult) -> str:
    return "english_passthrough" if result.status == "same_locale" else "provider_error"


# ──────────────────────── SourceRef ──────────────────────────────────────


@dataclasses.dataclass(frozen=True)
class SourceRef:
    """Identifies a unique translatable string by namespace + source id +
    source version. Two refs with identical (namespace, source_id,
    source_version) refer to the same canonical English text — the seam
    serves the same cached translation for both.

    source_version is the cache-busting key. When an author edits the
    canonical English source, callers must bump source_version
    (typically by hashing source_text + updated_at) so stale
    translations from before the edit become unreachable. Use
    source_version_from_text() to compute consistently across services.
    """

    namespace: str
    source_id: str
    source_version: str
    source_text: str
    role: TranslationRole = "plain"


def source_version_from_text(*parts: str) -> str:
    """Derive a stable 16-hex-char cache-key suffix from the source text
    (and any other inputs the caller wants to bust on). Callers that
    want updated_at-based busting should pass `(text, updated_at_iso)`.

    Identical inputs yield identical output. Different inputs yield
    different output (sha256-strong). Truncated to 8 bytes / 16 hex
    chars — plenty of collision-resistance within a namespace and
    small enough to keep cache keys readable.
    """
    h = hashlib.sha256()
    for i, part in enumerate(parts):
        if i > 0:
            h.update(b"|")
        h.update(part.encode("utf-8"))
    return h.hexdigest()[:16]


# ──────────────────────── Dependency protocols ───────────────────────────


@runtime_checkable
class Cache(Protocol):
    """Translation cache abstraction. Implementations live service-side
    (Redis-backed) so this package doesn't pull in aioredis.

    Sweep AAAAA: marked @runtime_checkable so production code can
    isinstance-check seam dependencies — the seam itself doesn't
    rely on this, but tests + alternative wirings benefit.
    """

    async def get(self, key: str) -> tuple[str | None, float | None]:
        """Return (value, age_seconds). When no entry exists, return
        (None, None)."""

    async def set(self, key: str, value: str, ttl_seconds: float) -> None: ...


@runtime_checkable
class OverrideStore(Protocol):
    """Reads admin-approved translations from localization.translations.

    The seam consults overrides BEFORE the cache so admin-curated
    strings always win over machine translations — even fresh cache
    entries get bypassed.

    Filter on status AND source_version server-side: only status in
    ('approved', 'override') AND source_version = requested version
    should be returned. Stale-source-version rows must NOT surface —
    they were reviewed against different English text. Implementations
    should flip stale rows to 'pending_review' out-of-band so admin-ui
    catches them in the audit queue.
    """

    async def lookup(
        self,
        namespace: str,
        source_id: str,
        source_version: str,
        target_locale: str,
    ) -> str | None: ...


@runtime_checkable
class PersistedStore(Protocol):
    """Reads back the status='machine' rows the TranslationPersister wrote.

    Same shape as OverrideStore, different status filter: only rows
    whose source_version equals the requested one. The seam consults it
    after override + cache miss and before the provider, and applies the
    stand-in rule itself (a row identical to the source AND prose is a
    miss). Implementations that also provide ``batch_lookup`` (see
    BatchOverrideStore) collapse a batch to one query.
    """

    async def lookup(
        self,
        namespace: str,
        source_id: str,
        source_version: str,
        target_locale: str,
    ) -> str | None: ...


class Metrics(Protocol):
    """One Record call per Seam.translate invocation, labeled by
    (namespace, target_locale, source). See module docstring for the
    canonical source values."""

    def record(self, namespace: str, target_locale: str, source: str) -> None: ...


# ──────────────────── Round 10A: persistence + guard protocols ───────────


@runtime_checkable
class TranslationPersister(Protocol):
    """Round 10A: write-through persistence for fresh provider calls.

    The seam invokes ``persist`` after every successful provider_call
    so the (ref, target, value) tuple lands in
    ``localization.dynamic_translations`` as ``status='machine'``.
    The next request for the same (namespace, source_id,
    source_version, target_locale) sees the row via the OverrideStore
    path (when admin promotes to ``approved``/``override``) or via
    the cache (Redis MGET). When the cache entry has expired the seam
    reads the machine row back through ``PersistedStore`` (when wired),
    so the LLM is re-invoked only when no usable row exists. Without a
    PersistedStore the row is write-only and an expired cache entry
    re-translates. A provider result identical to the row the seam just
    read is not persisted again.

    Pre-Round-10A the seam wrote only to Redis cache. Operator
    intent (Round 10) was "treat ui-strings as data" via the
    autotranslate-callback path documented at engine main.py:660 +
    seam.translate's docstring (line 619). The wire was missing.
    Persistence had to be added at the seam layer, not at the
    autotranslate-callback layer, because:

      1. The seam is the single chokepoint every consumer goes
         through (single-item ``translate`` + batched
         ``translate_batch`` + autotranslate-callback all flow
         through ``_call_provider`` / ``_provider_batch_call``).
         Adding it at the callback only would skip the structured
         content localizer + reusable-field-localizer code paths.

      2. The seam's source_version + namespace already match the
         persistence row shape — the callback would have had to
         re-derive both from the ``(resource_id, english, _)``
         tuple it receives.

      3. Errors are seam-layer concerns (cache failure already
         no-ops); same shape lets persistence failures degrade
         gracefully without bubbling to the user-facing request.

    Implementations: production wires
    ``DynClientPersister`` (HTTP to kielo-localization) in the
    engine + Go services. Tests use ``MapPersister`` for assertions.
    Default ``NoopPersister`` preserves pre-Round-10A behaviour
    for tests that don't care.

    All implementations MUST swallow internal errors — the seam
    falls back to source on provider error; it must NOT additionally
    fall back when persistence fails (the translation was successful;
    losing the persistence row only means the next request re-runs
    the LLM, which is degraded but still correct).
    """

    async def persist(
        self,
        ref: SourceRef,
        target_locale: str,
        translated_text: str,
    ) -> None: ...


@runtime_checkable
class SuspiciousTranslationGuard(Protocol):
    """Round 10A: quality gate for fresh provider output.

    Mirrors the canonical Sweep PP/QQ/KKK guard at
    ``content_localizer.ContentLocalizer._is_suspicious_translation``
    (Layer 2 in Sweep QQ Pattern B). Pre-Round-10A the guard ran
    only at ``_via_registry`` + ``_via_registry_batch``
    (structured_content_localizer.py lines 785 + 870). The seam
    path ``_call_provider`` had no guard hook — the
    autotranslate-callback shipping junk into ``dynamic_translations``
    would have silently landed.

    Guard implementations decide per (source, candidate, target) tuple
    whether the candidate is acceptable. Rule names mirror Sweep
    PP / QQ / KKK (1=identity, 2=foreign-text-injection, 3=repeated-
    token loop, 3a=short-output frequency, 3b=consecutive-run, 4=
    truncation, 5=single-source-token degeneracy, 5b=premature 1-char,
    6=glyph-replacement, 7=negation-injection for en/fi/sv/vi).

    Returns True when the candidate IS suspicious (callers fall back
    to source). False means accept.
    """

    def is_suspicious(
        self,
        source_text: str,
        candidate: str,
        target_locale: str,
    ) -> bool: ...


class NoopPersister:
    """Persistence that swallows every call. Use in tests + envs
    where kielo-localization is unreachable.

    Round 10A pre-existing services (kielo-shared seam consumers
    that haven't wired a real persister yet) default to this — same
    backward-compat contract as ``NoopCache`` / ``NoopOverrideStore``.
    """

    async def persist(
        self,
        ref: SourceRef,
        target_locale: str,
        translated_text: str,
    ) -> None:
        return None


class NoopGuard:
    """Guard that accepts everything. Use in tests + envs where the
    guard's domain knowledge (Vietnamese negation injection, Finnish
    morphology) isn't applicable.

    Pre-Round-10A this is the de-facto seam behaviour — every
    provider output was accepted unconditionally. Round 10A makes
    that explicit and pluggable.
    """

    def is_suspicious(
        self,
        source_text: str,
        candidate: str,
        target_locale: str,
    ) -> bool:
        return False


class MapPersister:
    """Deterministic in-memory persister for unit tests. Tests assert
    on ``.calls`` to verify the seam invoked persistence with the
    expected (ref, target, value) tuple.

    The tuple shape mirrors the persistence row that would land
    in ``localization.dynamic_translations``: (namespace, source_id,
    source_version, target_locale, translated_text). source_text /
    role are dropped because the row doesn't carry them — the
    source_version hash IS the de-facto reference to source_text.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str, str, str]] = []

    async def persist(
        self,
        ref: SourceRef,
        target_locale: str,
        translated_text: str,
    ) -> None:
        self.calls.append(
            (
                ref.namespace,
                ref.source_id,
                ref.source_version,
                target_locale,
                translated_text,
            )
        )


class AlwaysSuspiciousGuard:
    """Test guard that rejects every candidate. Lets tests assert the
    fall-back-to-source path fires when the guard fires."""

    def is_suspicious(
        self,
        source_text: str,
        candidate: str,
        target_locale: str,
    ) -> bool:
        return True


# Sweep AAAAA: Python sibling of Go TTTT-B BatchCache / BatchOverrideStore.
# When the seam's cache / override store satisfy these batch-aware
# protocols, translate_batch collapses N round-trips to 1 (composite
# override SELECT + Redis MGET + provider batch + pipelined cache SET).
# When they don't, the seam falls back to per-key gather — same shape
# as the pre-AAAAA translate_batch which was asyncio.gather over per-
# item translate. So existing wirings using NoopCache/NoopOverrideStore
# keep working without change.


@dataclasses.dataclass(frozen=True)
class CacheEntry:
    """Mirror of Go's localization.CacheEntry. BatchCache.batch_get
    returns dict[key, CacheEntry] so a missing key cleanly encodes
    "miss" without sentinel-None convention."""

    value: str
    age_seconds: float


@runtime_checkable
class BatchCache(Protocol):
    """Optional batch-aware extension of Cache. The seam runtime-checks
    via isinstance() and uses the fast path when wired."""

    async def batch_get(self, keys: list[str]) -> dict[str, "CacheEntry"]:
        """Return {key: CacheEntry} for every hit. Misses omitted."""

    async def batch_set(self, entries: dict[str, str], ttl_seconds: float) -> None: ...


@dataclasses.dataclass(frozen=True)
class OverrideRef:
    """Composite key for batch override lookups. Mirror of Go's
    localization.OverrideRef."""

    namespace: str
    source_id: str
    source_version: str


def override_batch_key(namespace: str, source_id: str, source_version: str) -> str:
    """Canonical packed key matching Go's OverrideBatchKey. Used as
    dict key in BatchOverrideStore.batch_lookup return values."""
    return f"{namespace}|{source_id}|{source_version}"


@runtime_checkable
class BatchOverrideStore(Protocol):
    """Optional batch-aware extension of OverrideStore. Production
    impls (PgxBatchOverrideStore) issue 1 composite-tuple SELECT for
    the whole batch instead of N single-row SELECTs."""

    async def batch_lookup(
        self,
        refs: list["OverrideRef"],
        target_locale: str,
    ) -> dict[str, str]:
        """Return {override_batch_key(...): translated_text} for every
        hit. Misses omitted from the map."""


# ──────────────────────── Noop/test implementations ──────────────────────


class NoopCache:
    """Cache that never hits. Use in environments without Redis. The
    seam still works — every translation just goes to the provider."""

    async def get(self, key: str) -> tuple[str | None, float | None]:
        return None, None

    async def set(self, key: str, value: str, ttl_seconds: float) -> None:
        return None


class NoopOverrideStore:
    """OverrideStore that always returns 'not found'."""

    async def lookup(
        self,
        namespace: str,
        source_id: str,
        source_version: str,
        target_locale: str,
    ) -> str | None:
        return None


class MapOverrideStore:
    """Deterministic in-memory OverrideStore for unit tests. Keys are
    'namespace|source_id|source_version|target_locale'. Use '*' as
    source_version to match any version in tests that don't exercise
    version semantics."""

    def __init__(self, entries: dict[str, str] | None = None) -> None:
        self._entries = dict(entries or {})

    async def lookup(
        self,
        namespace: str,
        source_id: str,
        source_version: str,
        target_locale: str,
    ) -> str | None:
        exact = self._entries.get(
            f"{namespace}|{source_id}|{source_version}|{target_locale}"
        )
        if exact is not None:
            return exact
        return self._entries.get(f"{namespace}|{source_id}|*|{target_locale}")

    def set(
        self,
        namespace: str,
        source_id: str,
        source_version: str,
        target_locale: str,
        value: str,
    ) -> None:
        self._entries[f"{namespace}|{source_id}|{source_version}|{target_locale}"] = (
            value
        )


class NoopPersistedStore:
    """PersistedStore that always misses (the pre-persisted-tier behaviour)."""

    async def lookup(
        self,
        namespace: str,
        source_id: str,
        source_version: str,
        target_locale: str,
    ) -> str | None:
        return None


def _usable_persisted(ref: SourceRef, value: str | None) -> bool:
    """A persisted machine row may be served unless it is a stand-in.

    Rows written before provenance tracking can hold the source itself in
    place of a translation. Identical-to-source is legitimate for short
    strings (brand names, greetings) but not for prose, so that
    combination is treated as a miss and the provider is asked again.
    """
    if not value or not value.strip():
        return False
    return not (is_source_echo(ref.source_text, value) and is_prose(ref.source_text))


class NoopMetrics:
    def record(self, namespace: str, target_locale: str, source: str) -> None:
        return None


class CountingMetrics:
    """In-memory Metrics for tests. Lets tests assert the resolution
    path taken for a given input without standing up Prometheus."""

    def __init__(self) -> None:
        self._counts: dict[tuple[str, str, str], int] = {}

    def record(self, namespace: str, target_locale: str, source: str) -> None:
        key = (namespace, target_locale, source)
        self._counts[key] = self._counts.get(key, 0) + 1

    def count(self, namespace: str, target_locale: str, source: str) -> int:
        return self._counts.get((namespace, target_locale, source), 0)

    def total(self) -> int:
        return sum(self._counts.values())


# ──────────────────────── Seam ───────────────────────────────────────────


@dataclasses.dataclass(frozen=True)
class SeamConfig:
    """Seam knobs. Defaults match production expectations for content."""

    fresh_ttl_seconds: float = 24 * 60 * 60
    stale_ttl_seconds: float = 6 * 24 * 60 * 60
    guard_rejection_ttl_seconds: float = 15 * 60


class Seam:
    """High-level translation entry point per ADR-007.

    Wire dependencies once at service startup and call ``translate`` /
    ``translate_batch`` per request. The Seam never raises on provider
    errors — it falls back to source text so the UI always has
    something to render.
    """

    def __init__(
        self,
        registry: LocalizationRegistry,
        *,
        cache: Cache | None = None,
        overrides: OverrideStore | None = None,
        metrics: Metrics | None = None,
        config: SeamConfig | None = None,
        # Round 10A: optional write-through to dynamic_translations
        # + suspicious-translation guard at provider-call boundary.
        # Default Noop impls preserve pre-Round-10A behaviour for
        # tests + dev envs without kielo-localization.
        persister: TranslationPersister | None = None,
        guard: SuspiciousTranslationGuard | None = None,
        persisted: PersistedStore | None = None,
    ) -> None:
        self._registry = registry
        self._cache = cache or NoopCache()
        self._overrides = overrides or NoopOverrideStore()
        self._metrics = metrics or NoopMetrics()
        self._config = config or SeamConfig()
        self._persister = persister or NoopPersister()
        self._guard = guard or NoopGuard()
        self._persisted = persisted
        self._inflight: dict[str, asyncio.Future[str]] = {}
        self._swr_inflight: set[str] = set()
        self._lock = asyncio.Lock()

    async def translate(self, ref: SourceRef, target_locale: str) -> str:
        """Resolve ref to a localized string. Never returns empty for a
        non-empty source_text — every error path falls back to source."""
        # Sweep YYYY: record 1 ref per single-item resolve (sibling of
        # Go seam's RecordBudget on Translate).
        _record_budget(_BudgetKind.REF_RESOLVED, 1)
        source, value = await self._resolve(ref, target_locale)
        self._metrics.record(ref.namespace, target_locale, source)
        return value

    async def translate_batch(
        self,
        refs: Iterable[SourceRef],
        target_locale: str,
    ) -> list[str]:
        """Sweep AAAAA: true batch path mirroring Go TTTT-B
        seam.go:184-273. Three phases, each recording exactly 1
        per-kind budget regardless of fan-out N:

          Phase 1: 1 composite-tuple override lookup (BatchOverrideStore)
          Phase 2: 1 Redis MGET (BatchCache)
          Phase 3: 1 provider batch call + pipelined cache write-back

        Falls back to per-key gather when the cache / override store
        don't satisfy the batch protocols — so existing wirings using
        NoopCache/NoopOverrideStore keep working unchanged. The per-
        kind budget counts in fallback mode reflect the actual
        fan-out (matching pre-AAAAA behaviour); only the batch-
        protocol path collapses to O(1) non-REF counters.

        Dedup, in two layers:
          - WITHIN one batch, refs sharing a (source_text, role) pair
            collapse to a single provider item and the result fans back
            out (see _provider_batch_call). Callers routinely produce
            such duplicates — the same string under different source_ids
            (shared step instructions, a base word cited by several
            exercises), or one resource listed twice.
          - ACROSS calls, the batch path does NOT dedupe against
            in-flight per-key translate() calls: concurrent
            translate_batch + translate on the same source_version may
            issue duplicate provider calls. Acceptable because the
            provider's own caching layer (RedisCacheDecorator in the
            engine chain) catches the duplicate before it reaches the
            LLM. Same tradeoff as Go seam.go:184 documents.

        Never returns empty for a non-empty source_text — every error
        path falls back to source.
        """
        refs_list = list(refs)
        if not refs_list:
            return []

        # Sweep AAAAA: record REF_RESOLVED for the whole batch up front.
        # Matches Go seam.go:217 RecordBudget(BudgetKindRefResolved, N).
        # Each per-item translate() records 1 — we don't double-count
        # because translate() isn't called on the batch path.
        _record_budget(_BudgetKind.REF_RESOLVED, len(refs_list))

        out: list[str] = [""] * len(refs_list)

        # English-passthrough short-circuit: refs with empty source_text
        # or target=en never touch backing stores. Filter into residue
        # that needs phases 1-3.
        target_str = str(target_locale) if target_locale is not None else ""
        target = target_str.strip().lower() if target_str else ""
        residue: list[tuple[int, SourceRef, str]] = []  # (idx, ref, cache_key)
        for i, ref in enumerate(refs_list):
            if not ref.source_text or not ref.source_text.strip():
                out[i] = ""
                self._metrics.record(ref.namespace, target, "english_passthrough")
                continue
            if not target or target == TIER_A_LOCALE:
                out[i] = ref.source_text
                self._metrics.record(ref.namespace, target, "english_passthrough")
                continue
            residue.append((i, ref, self._cache_key(ref, target)))
        if not residue:
            return out

        # Phase 1: batch override lookup. 1 SQL RTT via BatchOverrideStore;
        # fallback to per-ref gather when the store doesn't implement it.
        _record_budget(_BudgetKind.OVERRIDE_LOOKUP, 1)
        override_hits = await self._batch_override_lookup(residue, target)
        remaining_after_overrides: list[tuple[int, SourceRef, str]] = []
        for idx, ref, key in residue:
            batch_key = override_batch_key(
                ref.namespace, ref.source_id, ref.source_version
            )
            value = override_hits.get(batch_key)
            if value:
                out[idx] = value
                self._metrics.record(ref.namespace, target, "override")
                continue
            remaining_after_overrides.append((idx, ref, key))
        if not remaining_after_overrides:
            return out

        # Phase 2: batch cache lookup. 1 Redis MGET via BatchCache;
        # fallback to per-key gather when the cache doesn't implement it.
        _record_budget(_BudgetKind.CACHE_GET, 1)
        cache_hits = await self._batch_cache_get(
            list(dict.fromkeys(k for _, _, k in remaining_after_overrides))
        )
        remaining_after_cache: list[tuple[int, SourceRef, str]] = []
        for idx, ref, key in remaining_after_overrides:
            entry = cache_hits.get(key)
            if entry is None:
                remaining_after_cache.append((idx, ref, key))
                continue
            if entry.value == _GUARD_REJECTION_SENTINEL:
                out[idx] = ref.source_text
                self._metrics.record(ref.namespace, target, "guard_rejection_cache_hit")
                continue
            if entry.age_seconds <= self._config.fresh_ttl_seconds:
                out[idx] = entry.value
                self._metrics.record(ref.namespace, target, "cache_hit")
                continue
            if (
                entry.age_seconds
                <= self._config.fresh_ttl_seconds + self._config.stale_ttl_seconds
            ):
                self._kickoff_swr(ref, target, key)
                out[idx] = entry.value
                self._metrics.record(ref.namespace, target, "cache_swr")
                continue
            remaining_after_cache.append((idx, ref, key))
        if not remaining_after_cache:
            return out

        # Phase 2b: persisted machine rows. 1 SQL RTT when wired; rows that
        # exist are served and refill the cache instead of re-calling the LLM.
        known_rows: dict[str, str] = {}
        if self._persisted is not None:
            rows = await self._batch_lookup(
                self._persisted, remaining_after_cache, target
            )
            served: dict[str, str] = {}
            still: list[tuple[int, SourceRef, str]] = []
            for idx, ref, key in remaining_after_cache:
                row = rows.get(
                    override_batch_key(ref.namespace, ref.source_id, ref.source_version)
                )
                if row is None:
                    still.append((idx, ref, key))
                    continue
                known_rows[key] = row
                if _usable_persisted(ref, row):
                    out[idx] = row
                    served[key] = row
                    self._metrics.record(ref.namespace, target, "persisted")
                    continue
                still.append((idx, ref, key))
            await self._cache_write(served)
            remaining_after_cache = still
            if not remaining_after_cache:
                return out

        # Phase 3: provider batch call + cache write-back. 1 LLM RTT.
        _record_budget(_BudgetKind.PROVIDER_CALL, 1)
        await self._provider_batch_call(remaining_after_cache, target, out, known_rows)
        return out

    # ───────────── Sweep AAAAA: batch-phase helpers ──────────────────

    async def _batch_override_lookup(
        self,
        residue: list[tuple[int, SourceRef, str]],
        target: str,
    ) -> dict[str, str]:
        return await self._batch_lookup(self._overrides, residue, target)

    @staticmethod
    async def _batch_lookup(
        store: OverrideStore | PersistedStore,
        residue: list[tuple[int, SourceRef, str]],
        target: str,
    ) -> dict[str, str]:
        """Returns {override_batch_key: translated_text} for every hit.
        Misses omitted. Uses batch_lookup when the store provides it;
        falls back to per-ref lookup gather."""
        if isinstance(store, BatchOverrideStore):
            ref_list = [
                OverrideRef(r.namespace, r.source_id, r.source_version)
                for _, r, _ in residue
            ]
            try:
                return await store.batch_lookup(ref_list, target)
            except Exception:
                logger.exception("seam batch_lookup failed; falling back to per-ref")
        # Fallback: per-ref gather. Same shape the pre-AAAAA seam used.
        hits: dict[str, str] = {}
        coros = [
            store.lookup(r.namespace, r.source_id, r.source_version, target)
            for _, r, _ in residue
        ]
        values = await asyncio.gather(*coros, return_exceptions=True)
        for (_, r, _), val in zip(residue, values):
            if isinstance(val, BaseException):
                logger.error("seam per-ref lookup failed: %s", val)
                continue
            if val:
                hits[override_batch_key(r.namespace, r.source_id, r.source_version)] = (
                    val
                )
        return hits

    async def _batch_cache_get(self, keys: list[str]) -> dict[str, CacheEntry]:
        """Returns {key: CacheEntry} for every hit. Misses omitted."""
        if isinstance(self._cache, BatchCache):
            try:
                return await self._cache.batch_get(keys)
            except Exception:
                logger.exception("seam batch_cache_get failed; falling back to per-key")
        # Fallback: per-key gather over Cache.get
        hits: dict[str, CacheEntry] = {}
        coros = [self._cache.get(k) for k in keys]
        pairs = await asyncio.gather(*coros)
        for k, (value, age) in zip(keys, pairs):
            if value is not None and age is not None:
                hits[k] = CacheEntry(value=value, age_seconds=age)
        return hits

    async def _provider_batch_call(
        self,
        remaining: list[tuple[int, SourceRef, str]],
        target: str,
        out: list[str],
        known_rows: dict[str, str] | None = None,
    ) -> None:
        """One provider batch call + pipelined cache write-back. On
        any error, falls back to source text per ref (never raises)."""
        try:
            provider = self._registry.resolve(
                source_locale=TIER_A_LOCALE, target_locale=target
            )
        except Exception:
            logger.exception("seam batch provider resolve failed")
            for idx, ref, _ in remaining:
                out[idx] = ref.source_text
                self._metrics.record(ref.namespace, target, "provider_error")
            return

        # Intra-batch dedup. The provider translates each item purely from
        # (text, role, source_locale, target_locale), so two refs sharing
        # that tuple can only ever get the same answer — sending both buys
        # nothing and costs tokens. Callers legitimately produce duplicates:
        # source_id differs per resource while the string does not (shared
        # step instructions, repeated CTA copy, the same base word cited by
        # several exercises), and a caller may list one resource twice.
        # Each ORIGINAL ref still gets its own cache write-back, persist and
        # metric below — only the provider fan-out collapses.
        unit_of: list[tuple[str, str]] = [
            (r.source_text, str(r.role)) for _, r, _ in remaining
        ]
        item_index_of_unit: dict[tuple[str, str], int] = {}
        items: list[TranslationItem] = []
        for (_, ref, key), unit in zip(remaining, unit_of):
            if unit in item_index_of_unit:
                continue
            item_index_of_unit[unit] = len(items)
            items.append(
                TranslationItem(text=ref.source_text, role=ref.role, cache_key=key)
            )
        collapsed = len(remaining) - len(items)
        if collapsed:
            logger.debug(
                "seam batch collapsed %d duplicate unit(s) of %d before provider call",
                collapsed,
                len(remaining),
            )

        try:
            results = await provider.translate_batch(
                items,
                source_locale=TIER_A_LOCALE,
                target_locale=target,
            )
        except Exception as exc:
            logger.exception("seam batch provider translate_batch failed")
            external_api_failure_emit(
                provider=str(getattr(provider, "provider_id", "") or "localization"),
                operation="localization.translate_batch",
                exc=exc,
            )
            for idx, ref, _ in remaining:
                out[idx] = ref.source_text
                self._metrics.record(ref.namespace, target, "provider_error")
            return

        # Provider contract: results align 1-1 with items, in order.
        # Any length mismatch is a provider bug; fall back to source.
        if len(results) != len(items):
            logger.error(
                "seam batch provider returned %d results for %d items",
                len(results),
                len(items),
            )
            for idx, ref, _ in remaining:
                out[idx] = ref.source_text
                self._metrics.record(ref.namespace, target, "provider_error")
            return

        # Re-expand: every original position reads the result of the unit it
        # shares, so `results` lines up 1-1 with `remaining` again from here.
        results = [results[item_index_of_unit[unit]] for unit in unit_of]

        # Round 10A: guard + persist contracts mirror _call_provider.
        # write_set is cache-writes; persist_set is dynamic_translations
        # writes. Guard rejection at this layer falls back to source +
        # records provider_error metric (visible to operators in the
        # same dashboard as natural provider failures).
        # write_set is keyed, so it dedupes itself; persist_set is a list, so
        # a ref listed twice would issue the same upsert twice.
        write_set: dict[str, str] = {}
        rejection_set: dict[str, str] = {}
        persist_set: dict[str, tuple[SourceRef, str]] = {}
        for (idx, ref, key), result in zip(remaining, results):
            if result.is_passthrough:
                # The provider answered with the source standing in for a
                # translation (outage, timeout, empty reply, same locale).
                # Caching or persisting it would pin the source language for
                # the whole TTL, so serve it and write nothing.
                out[idx] = ref.source_text
                self._metrics.record(ref.namespace, target, _passthrough_tag(result))
                continue
            value = (result.text or "").strip()
            if not value:
                out[idx] = ref.source_text
                self._metrics.record(ref.namespace, target, "empty_translation")
                continue
            if self._guard.is_suspicious(ref.source_text, value, target):
                logger.warning(
                    "seam batch guard rejected provider output",
                    extra={
                        "namespace": ref.namespace,
                        "source_id": ref.source_id,
                        "target": target,
                    },
                )
                out[idx] = ref.source_text
                self._metrics.record(ref.namespace, target, "guard_rejected")
                rejection_set[key] = _GUARD_REJECTION_SENTINEL
                continue
            out[idx] = value
            write_set[key] = value
            if (known_rows or {}).get(key) != value:
                persist_set[key] = (ref, value)
            self._metrics.record(ref.namespace, target, "provider_call")

        await self._cache_write(write_set)

        if rejection_set:
            await self._cache_rejections(rejection_set)

        # Round 10A: dynamic_translations write-through for the batch.
        # Per-item persister.persist gathered concurrently. Each impl
        # is responsible for swallowing its own errors so one failed
        # row doesn't abort the rest of the batch.
        if persist_set:
            try:
                await asyncio.gather(
                    *(
                        self._persister.persist(ref, target, value)
                        for ref, value in persist_set.values()
                    ),
                    return_exceptions=True,
                )
            except Exception:
                logger.exception("seam batch persister gather failed")

    async def _cache_write(self, write_set: dict[str, str]) -> None:
        if not write_set:
            return
        ttl = self._config.fresh_ttl_seconds + self._config.stale_ttl_seconds
        cache_ok = False
        if isinstance(self._cache, BatchCache):
            try:
                await self._cache.batch_set(write_set, ttl)
                cache_ok = True
            except Exception:
                logger.exception("seam batch_set failed; falling back to per-key")
        if not cache_ok:
            try:
                await asyncio.gather(
                    *(self._cache.set(k, v, ttl) for k, v in write_set.items())
                )
            except Exception:
                logger.exception("seam batch cache write-back fallback failed")

    async def _persisted_row(self, ref: SourceRef, target: str) -> str | None:
        if self._persisted is None:
            return None
        try:
            return await self._persisted.lookup(
                ref.namespace, ref.source_id, ref.source_version, target
            )
        except Exception:
            logger.exception(
                "seam persisted lookup failed; falling through to provider",
                extra={
                    "namespace": ref.namespace,
                    "source_id": ref.source_id,
                    "target": target,
                },
            )
            return None

    # ──────────────────── resolution chain ───────────────────────────

    async def _resolve(self, ref: SourceRef, target_locale: str) -> tuple[str, str]:
        if not ref.source_text or not ref.source_text.strip():
            return "english_passthrough", ""

        # Coerce to str defensively: FastAPI Query objects, IntEnums and
        # other duck-typed values reach the seam from direct test calls.
        # Forcing str() keeps the seam tolerant of caller weirdness; if
        # the value can't be stringified meaningfully the lower() result
        # is empty and we fall through to english_passthrough.
        target_str = str(target_locale) if target_locale is not None else ""
        target = target_str.strip().lower() if target_str else ""
        if not target or target == TIER_A_LOCALE:
            return "english_passthrough", ref.source_text

        # Sweep YYYY: per-phase counters. Sibling of the Go seam's
        # RecordBudget calls in seam.go::Translate. Override lookup
        # always runs (the override store hit/miss is what the counter
        # measures — the lookup itself counts regardless of outcome).
        _record_budget(_BudgetKind.OVERRIDE_LOOKUP, 1)
        override = await self._overrides.lookup(
            ref.namespace,
            ref.source_id,
            ref.source_version,
            target,
        )
        if override:
            return "override", override

        cache_key = self._cache_key(ref, target)
        _record_budget(_BudgetKind.CACHE_GET, 1)
        cached_value, cached_age = await self._cache.get(cache_key)
        if cached_value is not None and cached_age is not None:
            if cached_value == _GUARD_REJECTION_SENTINEL:
                return "guard_rejection_cache_hit", ref.source_text
            if cached_age <= self._config.fresh_ttl_seconds:
                return "cache_hit", cached_value
            if (
                cached_age
                <= self._config.fresh_ttl_seconds + self._config.stale_ttl_seconds
            ):
                self._kickoff_swr(ref, target, cache_key)
                return "cache_swr", cached_value

        return await self._provider_path(ref, target, cache_key)

    async def _provider_path(
        self,
        ref: SourceRef,
        target: str,
        cache_key: str,
    ) -> tuple[str, str]:
        # Single-flight: if another coroutine is already resolving this
        # key, await its future instead of issuing a duplicate provider
        # call. The lock is held only long enough to swap or read the
        # in-flight slot.
        async with self._lock:
            existing = self._inflight.get(cache_key)
            if existing is not None:
                future = existing
                shared = True
            else:
                future = asyncio.get_running_loop().create_future()
                self._inflight[cache_key] = future
                shared = False

        if shared:
            value = await asyncio.shield(future)
            return "cache_miss_share", value

        resolved_value: str | None = None
        try:
            source, value = await self._call_provider(ref, target, cache_key)
            resolved_value = value
            return source, value
        except Exception:
            logger.exception(
                "seam provider call failed",
                extra={
                    "namespace": ref.namespace,
                    "source_id": ref.source_id,
                    "target": target,
                },
            )
            resolved_value = ref.source_text
            # Distinguish provider_error from provider_call in metrics —
            # caller's metrics.record happens in translate(), so we
            # signal via the source tag.
            return "provider_error", resolved_value
        finally:
            if self._inflight.get(cache_key) is future:
                self._inflight.pop(cache_key, None)
            if not future.done():
                future.set_result(
                    resolved_value if resolved_value is not None else ref.source_text
                )

    async def _call_provider(
        self, ref: SourceRef, target: str, cache_key: str
    ) -> tuple[str, str]:
        """Returns (metric_source_tag, value).

        The tag is what the operator sees. It must distinguish the three
        ways a provider round-trip can fail to produce a usable string,
        because they have different owners: `provider_error` is the
        provider's, `empty_translation` means it answered with nothing
        (the learner silently gets English), and `guard_rejected` means
        it answered with something we refused — the wrong-language leak
        of 2026-08 is exactly this. Pre-fix this method returned only the
        value, so its caller tagged all three as `provider_call`: a
        SUCCESS. A guard rejection was indistinguishable from a good
        translation in metrics. Tags match the Go seam's vocabulary
        (seam.go:406-463, 561-592) so one dashboard serves both.
        """
        # Sweep YYYY: count each unique provider dispatch. Sibling of
        # Go seam's RecordBudget(PROVIDER_CALL) in the provider-path.
        # Single-flight coalescing in _provider_path means we only land
        # here for cache-misses that aren't already in flight, so this
        # counts unique LLM/opus-mt round-trips.
        row = await self._persisted_row(ref, target)
        if row is not None and _usable_persisted(ref, row):
            await self._cache.set(
                cache_key,
                row,
                self._config.fresh_ttl_seconds + self._config.stale_ttl_seconds,
            )
            return "persisted", row
        _record_budget(_BudgetKind.PROVIDER_CALL, 1)
        provider = self._registry.resolve(
            source_locale=TIER_A_LOCALE, target_locale=target
        )
        items = [
            TranslationItem(
                text=ref.source_text,
                role=ref.role,
                cache_key=cache_key,
            )
        ]
        results: list[TranslationResult] = await provider.translate_batch(
            items,
            source_locale=TIER_A_LOCALE,
            target_locale=target,
        )
        if not results:
            return "provider_error", ref.source_text
        if results[0].is_passthrough:
            # See _provider_batch_call: the source standing in for a
            # translation is served, never cached or persisted.
            return _passthrough_tag(results[0]), ref.source_text
        value = (results[0].text or "").strip()
        if not value:
            return "empty_translation", ref.source_text
        # Round 10A: suspicious-translation guard at the seam layer.
        # Pre-Round-10A the guard ran only at _via_registry — every
        # other seam consumer (autotranslate-callback, structured
        # content localizer batch helpers, reusable-field localizer)
        # accepted provider output blindly. Now every cache-miss that
        # comes through the seam gets quality-checked before we
        # persist OR cache it.
        if self._guard.is_suspicious(ref.source_text, value, target):
            # Format inline, do NOT rely on `extra`: the service log
            # formatter renders only the message, so these fields were
            # dropped and prod showed 178 bare "seam guard rejected provider
            # output" lines in 24h with nothing to attribute them to. The Go
            # seam's logTranslationFallback already formats inline; this
            # matches it so both sides are greppable the same way.
            logger.warning(
                "seam guard rejected provider output "
                "namespace=%s source_id=%s target=%s",
                ref.namespace,
                ref.source_id,
                target,
            )
            await self._cache_rejections({cache_key: _GUARD_REJECTION_SENTINEL})
            return "guard_rejected", ref.source_text
        # Cache write-through. Cache failures swallowed at impl layer
        # (NoopCache no-op; production RedisCache logs + returns).
        await self._cache.set(
            cache_key,
            value,
            self._config.fresh_ttl_seconds + self._config.stale_ttl_seconds,
        )
        # Round 10A: dynamic_translations write-through. Persister
        # failures must NOT bubble — the translation was successful,
        # losing the persistence row only means the next request re-
        # runs the LLM (degraded but correct). NoopPersister swallows;
        # production DynClientPersister logs + returns silently.
        if row == value:
            return "provider_call", value
        try:
            await self._persister.persist(ref, target, value)
        except Exception:
            logger.exception(
                "seam persister failed (degrading to cache-only)",
                extra={
                    "namespace": ref.namespace,
                    "source_id": ref.source_id,
                    "target": target,
                },
            )
        return "provider_call", value

    async def _cache_rejections(self, entries: dict[str, str]) -> None:
        ttl = self._config.guard_rejection_ttl_seconds
        if not entries or ttl <= 0:
            return
        if isinstance(self._cache, BatchCache):
            try:
                await self._cache.batch_set(entries, ttl)
                return
            except Exception:
                logger.exception(
                    "seam guard-rejection batch cache failed; falling back to per-key"
                )
        try:
            await asyncio.gather(
                *(self._cache.set(k, v, ttl) for k, v in entries.items())
            )
        except Exception:
            logger.exception("seam guard-rejection cache write failed")

    def _kickoff_swr(self, ref: SourceRef, target: str, cache_key: str) -> None:
        if cache_key in self._swr_inflight:
            return
        self._swr_inflight.add(cache_key)

        async def refresh() -> None:
            try:
                await self._call_provider(ref, target, cache_key)
            except Exception:
                logger.exception(
                    "seam SWR refresh failed",
                    extra={
                        "namespace": ref.namespace,
                        "source_id": ref.source_id,
                        "target": target,
                    },
                )
            finally:
                self._swr_inflight.discard(cache_key)

        try:
            asyncio.get_event_loop().create_task(refresh())
        except RuntimeError:
            # No running loop — synchronous caller or shutdown. Drop
            # the refresh silently; the next request still gets stale
            # data within staleTTL.
            self._swr_inflight.discard(cache_key)

    @staticmethod
    def _cache_key(ref: SourceRef, target: str) -> str:
        return (
            f"kielo:i18n:{ref.namespace}:{ref.source_id}:{ref.source_version}:{target}"
        )
