"""Paid-LLM spend guard shared by every Python service.

Refuses paid provider calls outside production unless explicitly allowed, and
caps spend with a rolling 24h USD budget and an hourly call cap counted in
Redis. Refusals raise a typed `PaidLLMCallRefused` and log one loud line.

Env (read at call time):
  ENVIRONMENT (or ENV)      production|prod => prod; anything else => non-prod.
                            Unset on Cloud Run (K_SERVICE set) counts as prod.
  LLM_ALLOW_PAID_CALLS      non-prod only: must be "true" to call a paid model.
  LLM_DAILY_BUDGET_USD      rolling 24h cap. Default 2.00 non-prod, 0 (off) prod.
                            Counts the google pool (Gemini, and any provider that is
                            not Anthropic).
  LLM_DAILY_BUDGET_USD_ANTHROPIC  the same cap for the anthropic pool (Claude).
                            Default 2.00 non-prod, 0 (off) prod. Anthropic spend
                            never counts against LLM_DAILY_BUDGET_USD and vice
                            versa; the learner reserve share and learner families
                            apply to each pool against its own budget.
  LLM_HOURLY_CALL_CAP       calls per clock hour, all providers together. Default 200 non-prod, 0 (off) prod.
  LLM_GLOBAL_LEARNER_RESERVE_SHARE  0..1 (default 0 = off). Share of the global
                            rolling cap kept for learner-facing families: a
                            background family is refused (reason
                            daily_budget_reserve) once global spend reaches
                            cap * (1 - share); learner families use the full cap.
  llm_learner_waiting_var   ContextVar[bool | None], set by the caller that
                            knows whether a person waits on the call. When set
                            it decides reserve eligibility (True never refused
                            by the reserve, False refused above the line, even
                            while LLM_LEARNER_FAMILIES is empty). When None the
                            family list below decides.
  LLM_LEARNER_FAMILIES      fallback when llm_learner_waiting_var is unset: list (separated by , ; | or space; "|" survives
                            `gcloud run --set-env-vars`) of learner-facing families (the ones a
                            person waits on). An allow-list: every other family,
                            and an unattributed call, is background. The reserve
                            is inactive while the list is empty.
  LLM_GUARD_SHADOW_RULES    list (same separators) of refusal rules that run in
                            shadow: the rule does not refuse, it logs
                            LLM_GUARD_WOULD_REFUSE (at most once a minute per
                            reason and task, with a count). Shadowable:
                            daily_budget_reserve, family_daily_budget,
                            hourly_cap. daily_budget (the hard global cap) is
                            never shadowable and is ignored here. A change to a
                            refusal rule ships in shadow for 24 h, is read, then
                            enforced (decision D-khanh-ltr).
  LLM_GUARD_EST_USD_PER_CALL  cost booked at admission (default 0.002) and
                            corrected by `record_actual_usd` when known.
  REDIS_URL | REDIS_HOST[:port] | REDIS_HOST + REDIS_PORT, REDIS_PASSWORD
                            counter store. REDIS_HOST may be "host:port" (the
                            convo VM passes it that way) or a redis:// URL.

Non-prod fails closed when Redis is unreachable; prod fails open (logged).
"""

from __future__ import annotations

import asyncio
import logging
import re
import os
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Optional

logger = logging.getLogger(__name__)

# The control-plane task family of the call in flight (kielo_shared.llmroute);
# set by the caller around a model call so the guard can book it per family.
llm_family_var: ContextVar[str] = ContextVar("llm_family", default="")

# Whether a person is waiting on the call in flight. The caller that knows sets
# it: True is never refused by the learner reserve (the hard cap still applies),
# False is background and refused above the reserve line. None (unset) falls
# back to LLM_LEARNER_FAMILIES, for callers that cannot tell.
llm_learner_waiting_var: ContextVar[Optional[bool]] = ContextVar(
    "llm_learner_waiting", default=None
)

RULE_DAILY_BUDGET = "daily_budget"
RULE_DAILY_BUDGET_RESERVE = "daily_budget_reserve"
RULE_FAMILY_DAILY_BUDGET = "family_daily_budget"
RULE_HOURLY_CAP = "hourly_cap"

# The refusal rules that may run in shadow. RULE_DAILY_BUDGET, the hard global
# cap, is deliberately absent: it must never be shadowable, whatever
# LLM_GUARD_SHADOW_RULES says. paid_calls_disabled and guard_unavailable are
# safety refusals and are not shadowable either.
SHADOWABLE_RULES = frozenset(
    {RULE_DAILY_BUDGET_RESERVE, RULE_FAMILY_DAILY_BUDGET, RULE_HOURLY_CAP}
)

_WOULD_REFUSE_INTERVAL_SECONDS = 60.0

# Budget pools. The google pool is the original global budget and keeps its
# Redis keys and env var, so a deploy does not reset its counters; any provider
# that is not Anthropic (unknown, empty, "jev") lands there. The anthropic pool
# has its own keys and LLM_DAILY_BUDGET_USD_ANTHROPIC.
POOL_GOOGLE = "google"
POOL_ANTHROPIC = "anthropic"

_PROD_NAMES = {"production", "prod"}
_KEY_PREFIX = "kielo:llmguard"
_MICRO = 1_000_000
_BUCKET_SECONDS = 3600
_WINDOW_BUCKETS = 24
_DEFAULT_NONPROD_BUDGET_USD = 2.00
_DEFAULT_NONPROD_HOURLY_CAP = 200
_DEFAULT_EST_USD_PER_CALL = 0.002


class PaidLLMCallRefused(RuntimeError):
    """A paid model call was refused by the guard. Deterministic: never retry."""

    def __init__(
        self, message: str, *, reason: str, task: str = "", pool: str = ""
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.task = task
        self.pool = pool


class PaidLLMCallsDisabled(PaidLLMCallRefused):
    """Non-production and LLM_ALLOW_PAID_CALLS is not true."""


class LLMBudgetExceeded(PaidLLMCallRefused):
    """Rolling daily USD budget or hourly call cap reached."""


class LLMGuardUnavailable(PaidLLMCallRefused):
    """Counter store unreachable in non-production (fail closed)."""


def is_production(env: dict[str, str] | None = None) -> bool:
    e = env if env is not None else os.environ
    # ENV is the older spelling: the convo VM set only ENV=production and
    # every paid call there was refused as non-prod (2026-10-03).
    name = (e.get("ENVIRONMENT") or e.get("ENV") or "").strip().lower()
    if name:
        return name in _PROD_NAMES
    return bool(e.get("K_SERVICE"))


def pool_for_provider(provider: str = "") -> str:
    """The budget pool a provider id (or model name) books into: anthropic for
    "anthropic-messages:claude-..." / "claude-..." style ids, google otherwise."""
    p = (provider or "").lower()
    if "anthropic" in p or "claude" in p:
        return POOL_ANTHROPIC
    return POOL_GOOGLE


def _budget_env(pool: str) -> str:
    if pool == POOL_ANTHROPIC:
        return "LLM_DAILY_BUDGET_USD_ANTHROPIC"
    return "LLM_DAILY_BUDGET_USD"


def _pool_budget(pool: str, e: Mapping[str, str], prod: bool) -> float:
    return _float(e, _budget_env(pool), 0.0 if prod else _DEFAULT_NONPROD_BUDGET_USD)


def _float(e: Mapping[str, str], key: str, default: float) -> float:
    raw = (e.get(key) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _int(e: Mapping[str, str], key: str, default: int) -> int:
    return int(_float(e, key, float(default)))


# The guard sits on audio paths: keep every Redis round trip short, fail open in
# production, and never wait on the store from an asyncio loop for longer than
# _LOOP_WAIT_SECONDS.
_REDIS_TIMEOUT_SECONDS = 0.2
_LOOP_WAIT_SECONDS = 0.25


def _split_host_port(raw: str) -> tuple[str, int | None]:
    host, sep, port = raw.rpartition(":")
    if sep and host and port.isdigit() and ":" not in host:
        return host, int(port)
    return raw, None


@dataclass(frozen=True)
class RedisTarget:
    """Where the counters live: a URL, or host/port/password."""

    url: str = ""
    host: str = ""
    port: int = 6379
    password: str | None = None


def redis_target(env: Mapping[str, str] | None = None) -> RedisTarget:
    """Resolve REDIS_URL | REDIS_HOST[:port] | REDIS_HOST + REDIS_PORT.

    Pure (no redis import): REDIS_HOST may carry its port ("10.0.0.3:6379", how
    the convo VM passes it) or be a redis:// URL. Raises RuntimeError when
    nothing is configured.
    """
    e = env if env is not None else os.environ
    url = (e.get("REDIS_URL") or "").strip()
    host = (e.get("REDIS_HOST") or "").strip()
    if not url and host.startswith(("redis://", "rediss://", "unix://")):
        url = host
    if url:
        return RedisTarget(url=url)
    if not host:
        raise RuntimeError("no REDIS_URL/REDIS_HOST configured")
    host, port = _split_host_port(host)
    return RedisTarget(
        host=host,
        port=port if port is not None else _int(e, "REDIS_PORT", 6379),
        password=(e.get("REDIS_PASSWORD") or None),
    )


def _default_redis_factory() -> Any:
    import redis  # type: ignore[import-not-found]
    from redis.backoff import NoBackoff  # type: ignore[import-not-found]
    from redis.retry import Retry  # type: ignore[import-not-found]

    target = redis_target()
    kwargs: dict[str, Any] = {
        "socket_connect_timeout": _REDIS_TIMEOUT_SECONDS,
        "socket_timeout": _REDIS_TIMEOUT_SECONDS,
        "decode_responses": True,
        # redis-py retries timeouts with backoff by default (seconds per call):
        # the guard fails fast and open instead.
        "retry": Retry(NoBackoff(), 0),
    }
    if target.url:
        return redis.Redis.from_url(target.url, **kwargs)
    return redis.Redis(
        host=target.host, port=target.port, password=target.password, **kwargs
    )


_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="llm-guard")


def _loop_running() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


_redis_factory: Callable[[], Any] = _default_redis_factory
_redis_client: Any = None
_clock: Callable[[], float] = time.time


def set_redis_factory(factory: Callable[[], Any] | None) -> None:
    """Test hook / explicit wiring. Resets the cached client."""
    global _redis_factory, _redis_client, _admit_script, _admit_script_client
    _redis_factory = factory or _default_redis_factory
    _redis_client = None
    _admit_script = None
    _admit_script_client = None


def set_clock(clock: Callable[[], float] | None) -> None:
    global _clock
    _clock = clock or time.time


def _client() -> Any:
    global _redis_client
    if _redis_client is None:
        _redis_client = _redis_factory()
    return _redis_client


def _learner_waiting_label(reason: str = "") -> str:
    """true, false or unset: what the caller set. A learner-reserve refusal is
    "false" even when the caller set nothing: the reserve only refuses a call it
    resolved as background (by LLM_LEARNER_FAMILIES), and "unset" there tripped
    the paid-calls-refused alert for designed background refusals (task=jev,
    2026-12-14)."""
    waiting = llm_learner_waiting_var.get()
    if waiting is None:
        return "false" if reason == RULE_DAILY_BUDGET_RESERVE else "unset"
    return "true" if waiting else "false"


def _refuse(exc: PaidLLMCallRefused) -> PaidLLMCallRefused:
    logger.error(
        "LLM_GUARD_REFUSED reason=%s task=%s pool=%s learner_waiting=%s detail=%s",
        exc.reason,
        exc.task or "-",
        exc.pool or "-",
        _learner_waiting_label(exc.reason),
        exc,
    )
    return exc


_would_refuse_lock = threading.Lock()
_would_refuse_state: dict[tuple[str, str], list[float]] = {}
_warned_unshadowable: set[str] = set()
_mono: Callable[[], float] = time.monotonic


def _shadow_rules(e: Mapping[str, str] | None = None) -> frozenset[str]:
    """Rules named in LLM_GUARD_SHADOW_RULES that may be shadowed."""
    env = e if e is not None else os.environ
    named = set(_LIST_SPLIT_RE.split(env.get("LLM_GUARD_SHADOW_RULES") or "")) - {""}
    for name in sorted(named - SHADOWABLE_RULES):
        if name not in _warned_unshadowable:
            _warned_unshadowable.add(name)
            logger.warning(
                "LLM_GUARD_SHADOW_IGNORED rule=%s is not shadowable (shadowable: %s)",
                name,
                ",".join(sorted(SHADOWABLE_RULES)),
            )
    return frozenset(named & SHADOWABLE_RULES)


def _would_refuse(
    reason: str,
    task: str,
    family: str,
    spent: str,
    line: str,
    pool: str = POOL_GOOGLE,
) -> None:
    """Shadow-mode stand-in for `_refuse`: log, never raise. At most one line a
    minute per (reason, task); `count` is the would-refusals since the last line."""
    key = (reason, task or "-")
    now = _mono()
    with _would_refuse_lock:
        state = _would_refuse_state.setdefault(
            key, [-_WOULD_REFUSE_INTERVAL_SECONDS, 0]
        )
        state[1] += 1
        if now - state[0] < _WOULD_REFUSE_INTERVAL_SECONDS:
            return
        count = int(state[1])
        state[0] = now
        state[1] = 0
    logger.error(
        "LLM_GUARD_WOULD_REFUSE reason=%s task=%s pool=%s family=%s "
        "learner_waiting=%s spent=%s line=%s count=%d",
        reason,
        key[1],
        pool,
        family or "-",
        _learner_waiting_label(reason),
        spent,
        line,
        count,
    )


def _usd(micro: int | float) -> str:
    return f"{micro / _MICRO:.2f}"


def _bucket(now: float) -> int:
    return int(now // _BUCKET_SECONDS)


def _usd_key(bucket: int, pool: str = POOL_GOOGLE) -> str:
    if pool == POOL_GOOGLE:
        return f"{_KEY_PREFIX}:usd:{bucket}"
    return f"{_KEY_PREFIX}:{pool}:usd:{bucket}"


def _calls_key(bucket: int) -> str:
    return f"{_KEY_PREFIX}:calls:{bucket}"


def paid_calls_enabled() -> bool:
    """False outside production unless LLM_ALLOW_PAID_CALLS=true.

    For background loops and schedulers to skip quietly instead of raising.
    """
    if is_production():
        return True
    return (os.environ.get("LLM_ALLOW_PAID_CALLS") or "").strip().lower() == "true"


def _family_usd_key(family: str, bucket: int) -> str:
    return f"{_KEY_PREFIX}:fam:{family}:usd:{bucket}"


def _family_budget(family: str) -> float:
    if not family:
        return 0.0
    try:
        from kielo_shared import llmroute

        return llmroute.daily_budget_usd(family)
    except Exception:
        return 0.0


# `gcloud run --set-env-vars` splits on commas, so a list passed through a deploy
# line uses "|" (or ";") between names.
_LIST_SPLIT_RE = re.compile(r"[,;|\s]+")


def _learner_reserve_threshold_micro(
    family: str, budget: float, e: Mapping[str, str]
) -> int:
    """Global spend (micro-USD) at which `family` is refused to keep the rest of
    the cap for learner-facing families; -1 when no reserve applies to it."""
    if budget <= 0:
        return -1
    share = min(1.0, max(0.0, _float(e, "LLM_GLOBAL_LEARNER_RESERVE_SHARE", 0.0)))
    if share <= 0:
        return -1
    waiting = llm_learner_waiting_var.get()
    if waiting is not None:
        if waiting:
            return -1
        return int(budget * (1.0 - share) * _MICRO)
    learner = set(_LIST_SPLIT_RE.split(e.get("LLM_LEARNER_FAMILIES") or "")) - {""}
    if not learner or family in learner:
        return -1
    return int(budget * (1.0 - share) * _MICRO)


def _reserve_refusal(
    spent_micro: int, budget: float, family: str, task: str, pool: str = POOL_GOOGLE
) -> PaidLLMCallRefused:
    return _refuse(
        LLMBudgetExceeded(
            f"rolling 24h {pool} LLM budget reserved for learner-facing work: background family "
            f"{family or '-'} refused at ${spent_micro / _MICRO:.2f} of ${budget:.2f}",
            reason=RULE_DAILY_BUDGET_RESERVE,
            task=task,
            pool=pool,
        )
    )


def _admit_family(
    family: str, task: str, est_micro: int, prod: bool, pool: str = POOL_GOOGLE
) -> None:
    """Rolling-24h per-family cap from the control plane; books the estimate."""
    budget = _family_budget(family)
    if budget <= 0:
        return
    current = _bucket(_clock())
    try:
        r = _client()
        keys = [_family_usd_key(family, current - i) for i in range(_WINDOW_BUCKETS)]
        spent_micro = sum(int(v or 0) for v in r.mget(keys))
        if spent_micro >= int(budget * _MICRO):
            if RULE_FAMILY_DAILY_BUDGET in _shadow_rules():
                _would_refuse(
                    RULE_FAMILY_DAILY_BUDGET,
                    task,
                    family,
                    _usd(spent_micro),
                    _usd(budget * _MICRO),
                    pool,
                )
            else:
                raise _refuse(
                    LLMBudgetExceeded(
                        f"family {family} daily budget reached (${spent_micro / _MICRO:.2f} of ${budget:.2f})",
                        reason=RULE_FAMILY_DAILY_BUDGET,
                        task=task,
                        pool=pool,
                    )
                )
        key = _family_usd_key(family, current)
        r.incrby(key, est_micro)
        r.expire(key, _BUCKET_SECONDS * (_WINDOW_BUCKETS + 1))
    except PaidLLMCallRefused:
        raise
    except Exception as exc:
        if prod:
            logger.error(
                "LLM_GUARD_UNAVAILABLE family budget failing open in production: %s",
                exc,
            )
            return
        raise _refuse(
            LLMGuardUnavailable(
                f"LLM spend counter unreachable ({type(exc).__name__}); refusing paid call",
                reason="guard_unavailable",
                task=task,
            )
        ) from exc


_ADMIT_SCRIPT_SRC = """
local nfam = tonumber(ARGV[1])
local est = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local wf, wh, wr = -1, -1, -1
if nfam > 0 then
  local spent = 0
  for i = 1, nfam do
    spent = spent + (tonumber(redis.call('GET', KEYS[i])) or 0)
  end
  if spent >= tonumber(ARGV[4]) then
    if ARGV[12] == '1' then wf = spent else return {1, spent, -1, -1, -1} end
  end
  redis.call('INCRBY', KEYS[1], est)
  redis.call('EXPIRE', KEYS[1], ttl)
end
if ARGV[5] == '0' then return {0, 0, wf, -1, -1} end
local calls = redis.call('INCR', KEYS[nfam + 1])
if calls == 1 then redis.call('EXPIRE', KEYS[nfam + 1], tonumber(ARGV[6])) end
local cap = tonumber(ARGV[7])
if cap > 0 and calls > cap then
  if ARGV[13] == '1' then wh = calls else return {2, calls, wf, -1, -1} end
end
if ARGV[8] == '1' then
  local spent = 0
  for i = nfam + 2, nfam + 1 + tonumber(ARGV[9]) do
    spent = spent + (tonumber(redis.call('GET', KEYS[i])) or 0)
  end
  if spent >= tonumber(ARGV[10]) then return {3, spent, wf, wh, -1} end
  if tonumber(ARGV[11]) >= 0 and spent >= tonumber(ARGV[11]) then return {4, spent, wf, wh, -1} end
  if tonumber(ARGV[14]) >= 0 and spent >= tonumber(ARGV[14]) then wr = spent end
  redis.call('INCRBY', KEYS[nfam + 2], est)
  redis.call('EXPIRE', KEYS[nfam + 2], ttl)
end
return {0, 0, wf, wh, wr}
"""

_admit_script: Any = None
_admit_script_client: Any = None


# Errors raised INSIDE a script ("Error running script ...", "user_script") are
# not "unsupported": the script may have booked part of the estimate already.
_SCRIPT_UNSUPPORTED_RE = re.compile(
    r"unknown command|noscript|crossslot|command not allowed|not supported",
    re.IGNORECASE,
)


def _script_unsupported() -> tuple[type[BaseException], ...]:
    try:
        from redis.exceptions import ResponseError  # type: ignore[import-not-found]
    except ImportError:
        return ()
    return (ResponseError,)


def _admit_scripted(
    family: str,
    family_budget: float,
    task: str,
    est_micro: int,
    budget: float,
    hourly_cap: int,
    prod: bool,
    reserve_micro: int = -1,
    reserve_shadow_micro: int = -1,
    pool: str = POOL_GOOGLE,
) -> bool:
    """The admission checks as ONE Redis round trip (same commands, same order,
    same early exits as `_admit_sequential`; the script makes them atomic too).

    Returns False when the store cannot run it, so the caller falls back.
    """
    global _admit_script, _admit_script_client
    current = _bucket(_clock())
    fam_on = family_budget > 0
    shadow = _shadow_rules()
    try:
        r = _client()
        if not hasattr(r, "register_script"):
            return False
        if _admit_script is None or _admit_script_client is not r:
            _admit_script = r.register_script(_ADMIT_SCRIPT_SRC)
            _admit_script_client = r
        keys: list[str] = []
        if fam_on:
            keys += [
                _family_usd_key(family, current - i) for i in range(_WINDOW_BUCKETS)
            ]
        keys.append(_calls_key(current))
        keys += [_usd_key(current - i, pool) for i in range(_WINDOW_BUCKETS)]
        global_on = budget > 0 or hourly_cap > 0
        args = [
            _WINDOW_BUCKETS if fam_on else 0,
            est_micro,
            _BUCKET_SECONDS * (_WINDOW_BUCKETS + 1),
            int(family_budget * _MICRO) if fam_on else 0,
            1 if global_on else 0,
            _BUCKET_SECONDS * 2,
            max(hourly_cap, 0),
            1 if budget > 0 else 0,
            _WINDOW_BUCKETS,
            int(budget * _MICRO) if budget > 0 else 0,
            reserve_micro,
            1 if RULE_FAMILY_DAILY_BUDGET in shadow else 0,
            1 if RULE_HOURLY_CAP in shadow else 0,
            reserve_shadow_micro,
        ]
        code, spent, would_family, would_hourly, would_reserve = (
            int(x) for x in _admit_script(keys=keys, args=args)
        )
    except _script_unsupported() as exc:
        # Only "this store cannot run scripts" falls back. Any other error may
        # come from a script that already booked part of the estimate, and the
        # sequential path would book it again.
        if _SCRIPT_UNSUPPORTED_RE.search(str(exc)):
            logger.warning(
                "LLM_GUARD admission script unsupported; using sequential path"
            )
            return False
        if prod:
            logger.error("LLM_GUARD_UNAVAILABLE failing open in production: %s", exc)
            return True
        raise _refuse(
            LLMGuardUnavailable(
                f"LLM spend counter unreachable ({type(exc).__name__}); refusing paid call",
                reason="guard_unavailable",
                task=task,
            )
        ) from exc
    except Exception as exc:
        if prod:
            logger.error("LLM_GUARD_UNAVAILABLE failing open in production: %s", exc)
            return True
        raise _refuse(
            LLMGuardUnavailable(
                f"LLM spend counter unreachable ({type(exc).__name__}); refusing paid call",
                reason="guard_unavailable",
                task=task,
            )
        ) from exc
    if code == 1:
        raise _refuse(
            LLMBudgetExceeded(
                f"family {family} daily budget reached (${spent / _MICRO:.2f} of ${family_budget:.2f})",
                reason=RULE_FAMILY_DAILY_BUDGET,
                task=task,
                pool=pool,
            )
        )
    if code == 2:
        raise _refuse(
            LLMBudgetExceeded(
                f"hourly LLM call cap reached ({hourly_cap}/h)",
                reason=RULE_HOURLY_CAP,
                task=task,
                pool=pool,
            )
        )
    if code == 3:
        raise _refuse(
            LLMBudgetExceeded(
                f"rolling 24h {pool} LLM budget reached (${spent / _MICRO:.2f} of ${budget:.2f})",
                reason=RULE_DAILY_BUDGET,
                task=task,
                pool=pool,
            )
        )
    if code == 4:
        raise _reserve_refusal(spent, budget, family, task, pool)
    if would_family >= 0:
        _would_refuse(
            RULE_FAMILY_DAILY_BUDGET,
            task,
            family,
            _usd(would_family),
            _usd(family_budget * _MICRO),
            pool,
        )
    if would_hourly >= 0:
        _would_refuse(
            RULE_HOURLY_CAP, task, family, str(would_hourly), str(hourly_cap), pool
        )
    if would_reserve >= 0:
        _would_refuse(
            RULE_DAILY_BUDGET_RESERVE,
            task,
            family,
            _usd(would_reserve),
            _usd(reserve_shadow_micro),
            pool,
        )
    return True


def admit_paid_call(
    task: str = "", *, provider: str = "", book: bool = True, family: str = ""
) -> None:
    """Gate one paid model call. Raises PaidLLMCallRefused, else books the call.

    Call immediately before the network request; every retry is a call.
    `book=False` only applies the paid-calls switch (no counters), for outer
    layers whose inner layer books each real call.
    """
    pool = pool_for_provider(provider)
    e = os.environ
    prod = is_production()
    if not prod and (e.get("LLM_ALLOW_PAID_CALLS") or "").strip().lower() != "true":
        raise _refuse(
            PaidLLMCallsDisabled(
                "paid LLM calls are disabled outside production; set LLM_ALLOW_PAID_CALLS=true to allow",
                reason="paid_calls_disabled",
                task=task,
                pool=pool,
            )
        )

    if not book:
        return

    family = family or llm_family_var.get()
    est_micro = int(
        max(0.0, _float(e, "LLM_GUARD_EST_USD_PER_CALL", _DEFAULT_EST_USD_PER_CALL))
        * _MICRO
    )
    budget = _pool_budget(pool, e, prod)
    hourly_cap = _int(
        e, "LLM_HOURLY_CALL_CAP", 0 if prod else _DEFAULT_NONPROD_HOURLY_CAP
    )
    family_budget = _family_budget(family) if family else 0.0
    if family_budget <= 0 and budget <= 0 and hourly_cap <= 0:
        return

    reserve_micro = _learner_reserve_threshold_micro(family, budget, e)
    reserve_shadow_micro = -1
    if reserve_micro >= 0 and RULE_DAILY_BUDGET_RESERVE in _shadow_rules(e):
        reserve_micro, reserve_shadow_micro = -1, reserve_micro
    if _admit_scripted(
        family,
        family_budget,
        task,
        est_micro,
        budget,
        hourly_cap,
        prod,
        reserve_micro,
        reserve_shadow_micro,
        pool,
    ):
        return
    _admit_sequential(
        family,
        task,
        est_micro,
        budget,
        hourly_cap,
        prod,
        reserve_micro,
        reserve_shadow_micro,
        pool,
    )


def _admit_sequential(
    family: str,
    task: str,
    est_micro: int,
    budget: float,
    hourly_cap: int,
    prod: bool,
    reserve_micro: int = -1,
    reserve_shadow_micro: int = -1,
    pool: str = POOL_GOOGLE,
) -> None:
    """One Redis round trip per command. Used when the store cannot run the
    admission script (a stub client, a cluster that rejects cross-slot keys)."""
    if family:
        _admit_family(family, task, est_micro, prod, pool)
    if budget <= 0 and hourly_cap <= 0:
        return
    now = _clock()
    current = _bucket(now)
    try:
        r = _client()
        calls_key = _calls_key(current)
        calls = int(r.incr(calls_key))
        if calls == 1:
            r.expire(calls_key, _BUCKET_SECONDS * 2)
        if hourly_cap > 0 and calls > hourly_cap:
            if RULE_HOURLY_CAP in _shadow_rules():
                _would_refuse(
                    RULE_HOURLY_CAP, task, family, str(calls), str(hourly_cap), pool
                )
            else:
                raise _refuse(
                    LLMBudgetExceeded(
                        f"hourly LLM call cap reached ({hourly_cap}/h)",
                        reason=RULE_HOURLY_CAP,
                        task=task,
                        pool=pool,
                    )
                )
        if budget > 0:
            keys = [_usd_key(current - i, pool) for i in range(_WINDOW_BUCKETS)]
            spent_micro = sum(int(v or 0) for v in r.mget(keys))
            if spent_micro >= int(budget * _MICRO):
                raise _refuse(
                    LLMBudgetExceeded(
                        f"rolling 24h {pool} LLM budget reached (${spent_micro / _MICRO:.2f} of ${budget:.2f})",
                        reason=RULE_DAILY_BUDGET,
                        task=task,
                        pool=pool,
                    )
                )
            if reserve_micro >= 0 and spent_micro >= reserve_micro:
                raise _reserve_refusal(spent_micro, budget, family, task, pool)
            if reserve_shadow_micro >= 0 and spent_micro >= reserve_shadow_micro:
                _would_refuse(
                    RULE_DAILY_BUDGET_RESERVE,
                    task,
                    family,
                    _usd(spent_micro),
                    _usd(reserve_shadow_micro),
                    pool,
                )
            usd_key = _usd_key(current, pool)
            r.incrby(usd_key, est_micro)
            r.expire(usd_key, _BUCKET_SECONDS * (_WINDOW_BUCKETS + 1))
    except PaidLLMCallRefused:
        raise
    except Exception as exc:
        if prod:
            logger.error("LLM_GUARD_UNAVAILABLE failing open in production: %s", exc)
            return
        raise _refuse(
            LLMGuardUnavailable(
                f"LLM spend counter unreachable ({type(exc).__name__}); refusing paid call",
                reason="guard_unavailable",
                task=task,
            )
        ) from exc


def _book(bookings: list[tuple[str, int]]) -> None:
    """INCRBY + EXPIRE for each (key, delta), in one pipelined round trip."""
    if not bookings:
        return
    r = _client()
    ttl = _BUCKET_SECONDS * (_WINDOW_BUCKETS + 1)
    if not hasattr(r, "pipeline"):
        for key, delta in bookings:
            r.incrby(key, delta)
            r.expire(key, ttl)
        return
    pipe = r.pipeline(transaction=False)
    for key, delta in bookings:
        pipe.incrby(key, delta)
        pipe.expire(key, ttl)
    pipe.execute()


def record_actual_usd(
    actual_usd: float, *, family: str = "", provider: str = ""
) -> None:
    """Replace the admission estimate with the real cost of the finished call,
    in the pool of the provider that served it (pass the same provider as the
    admission)."""
    family = family or llm_family_var.get()
    pool = pool_for_provider(provider)
    e = os.environ
    prod = is_production()
    budget = _pool_budget(pool, e, prod)
    family_on = bool(family) and _family_budget(family) > 0
    if budget <= 0 and not family_on:
        return
    est = int(
        max(0.0, _float(e, "LLM_GUARD_EST_USD_PER_CALL", _DEFAULT_EST_USD_PER_CALL))
        * _MICRO
    )
    delta = int(max(0.0, actual_usd) * _MICRO) - est
    if delta == 0:
        return
    current = _bucket(_clock())
    bookings: list[tuple[str, int]] = []
    if family_on:
        bookings.append((_family_usd_key(family, current), delta))
    if budget > 0:
        bookings.append((_usd_key(current, pool), delta))
    try:
        _book(bookings)
    except Exception as exc:
        logger.warning("LLM_GUARD spend adjust failed: %s", exc)


HEADROOM_OK = "ok"
HEADROOM_FAMILY_OVER = "family_daily_budget"
HEADROOM_GLOBAL_OVER = "daily_budget"
HEADROOM_RESERVE = "daily_budget_reserve"
HEADROOM_DISABLED = "paid_calls_disabled"
HEADROOM_UNAVAILABLE = "guard_unavailable"


def _headroom_blocking(family: str, prod: bool, provider: str = "") -> str:
    e = os.environ
    shadow = _shadow_rules(e)
    pool = pool_for_provider(provider)
    budget = _pool_budget(pool, e, prod)
    family_budget = _family_budget(family) if family else 0.0
    if budget <= 0 and family_budget <= 0:
        return HEADROOM_OK
    current = _bucket(_clock())
    r = _client()
    global_keys = (
        [_usd_key(current - i, pool) for i in range(_WINDOW_BUCKETS)]
        if budget > 0
        else []
    )
    family_keys = (
        [_family_usd_key(family, current - i) for i in range(_WINDOW_BUCKETS)]
        if family_budget > 0
        else []
    )
    if global_keys and family_keys and hasattr(r, "pipeline"):
        pipe = r.pipeline(transaction=False)
        pipe.mget(global_keys)
        pipe.mget(family_keys)
        global_vals, family_vals = pipe.execute()
    else:
        global_vals = r.mget(global_keys) if global_keys else None
        family_vals = None
    if global_keys:
        global_spent = sum(int(v or 0) for v in global_vals)
        if global_spent >= int(budget * _MICRO):
            return HEADROOM_GLOBAL_OVER
        reserve_micro = _learner_reserve_threshold_micro(family, budget, e)
        if reserve_micro >= 0 and global_spent >= reserve_micro:
            if RULE_DAILY_BUDGET_RESERVE not in shadow:
                return HEADROOM_RESERVE
            _would_refuse(
                RULE_DAILY_BUDGET_RESERVE,
                "session_headroom",
                family,
                _usd(global_spent),
                _usd(reserve_micro),
                pool,
            )
    if family_keys:
        if family_vals is None:
            family_vals = r.mget(family_keys)
        family_spent = sum(int(v or 0) for v in family_vals)
        if family_spent >= int(family_budget * _MICRO):
            if RULE_FAMILY_DAILY_BUDGET not in shadow:
                return HEADROOM_FAMILY_OVER
            _would_refuse(
                RULE_FAMILY_DAILY_BUDGET,
                "session_headroom",
                family,
                _usd(family_spent),
                _usd(family_budget * _MICRO),
                pool,
            )
    return HEADROOM_OK


def _headroom_failed(exc: BaseException, prod: bool) -> str:
    if prod:
        logger.error(
            "LLM_GUARD_UNAVAILABLE headroom check failing open: %s: %s",
            type(exc).__name__,
            exc,
        )
        return HEADROOM_OK
    return HEADROOM_UNAVAILABLE


def session_headroom(family: str = "", provider: str = "") -> str:
    """Read-only: why a new paid session may or may not start (HEADROOM_*).

    For callers that cannot be refused mid-flight (a live voice call): check once
    when the session is built, then book usage with ``record_usd``. The global
    rolling-24h budget wins over the family cap (a family over its cap may still
    run on a cheaper route; the global ceiling refuses). Books nothing.
    Production fails open when the counters are unreachable.

    ``provider`` picks the budget pool (default: google).

    Prefer ``asession_headroom`` from async code. Called on a running loop this
    reads the store on a worker thread and waits at most _LOOP_WAIT_SECONDS.
    """
    if not paid_calls_enabled():
        return HEADROOM_DISABLED
    family = family or llm_family_var.get()
    prod = is_production()
    try:
        if _loop_running():
            return _executor.submit(_headroom_blocking, family, prod, provider).result(
                timeout=_LOOP_WAIT_SECONDS
            )
        return _headroom_blocking(family, prod, provider)
    except Exception as exc:
        return _headroom_failed(exc, prod)


async def asession_headroom(family: str = "", provider: str = "") -> str:
    """``session_headroom`` without blocking the event loop at all."""
    if not paid_calls_enabled():
        return HEADROOM_DISABLED
    family = family or llm_family_var.get()
    prod = is_production()
    loop = asyncio.get_running_loop()
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(_executor, _headroom_blocking, family, prod, provider),
            timeout=_LOOP_WAIT_SECONDS + 0.15,
        )
    except Exception as exc:
        return _headroom_failed(exc, prod)


def has_headroom(family: str = "", provider: str = "") -> bool:
    return session_headroom(family, provider) == HEADROOM_OK


def _record_usd_blocking(
    micro: int, family: str, include_global: bool = True, provider: str = ""
) -> None:
    pool = pool_for_provider(provider)
    budget = _pool_budget(pool, os.environ, is_production())
    current = _bucket(_clock())
    try:
        bookings: list[tuple[str, int]] = []
        if family and _family_budget(family) > 0:
            bookings.append((_family_usd_key(family, current), micro))
        if budget > 0 and include_global:
            bookings.append((_usd_key(current, pool), micro))
        _book(bookings)
    except Exception as exc:
        logger.warning("LLM_GUARD spend booking failed: %s", exc)


def record_usd(
    usd: float,
    *,
    family: str = "",
    include_global: bool = True,
    provider: str = "",
) -> None:
    """Book the full cost of a call that was never admitted (a session admitted
    once by ``session_headroom``). Never raises, never waits on an asyncio loop.
    ``include_global=False`` books the family only (the global counter already
    holds the call's admission estimate). ``provider`` picks the budget pool."""
    micro = int(max(0.0, usd) * _MICRO)
    if micro == 0:
        return
    family = family or llm_family_var.get()
    if _loop_running():
        try:
            _executor.submit(
                _record_usd_blocking, micro, family, include_global, provider
            )
        except RuntimeError as exc:
            # The executor refuses work once the interpreter is shutting down.
            logger.warning("LLM_GUARD spend booking dropped (shutting down): %s", exc)
        return
    _record_usd_blocking(micro, family, include_global, provider)


__all__ = [
    "LLMBudgetExceeded",
    "LLMGuardUnavailable",
    "PaidLLMCallRefused",
    "PaidLLMCallsDisabled",
    "POOL_ANTHROPIC",
    "POOL_GOOGLE",
    "RULE_DAILY_BUDGET",
    "RULE_DAILY_BUDGET_RESERVE",
    "RULE_FAMILY_DAILY_BUDGET",
    "RULE_HOURLY_CAP",
    "SHADOWABLE_RULES",
    "admit_paid_call",
    "HEADROOM_DISABLED",
    "HEADROOM_FAMILY_OVER",
    "HEADROOM_GLOBAL_OVER",
    "HEADROOM_OK",
    "HEADROOM_RESERVE",
    "HEADROOM_UNAVAILABLE",
    "asession_headroom",
    "has_headroom",
    "is_production",
    "llm_family_var",
    "llm_learner_waiting_var",
    "paid_calls_enabled",
    "pool_for_provider",
    "record_actual_usd",
    "record_usd",
    "set_clock",
    "session_headroom",
    "set_redis_factory",
]
