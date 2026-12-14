"""Anthropic and google spend are separate rolling-24h budgets."""

from __future__ import annotations

import pytest

from kielo_shared.llm import spend_guard as sg

NOW = 1_000_000.0
B = sg._bucket(NOW)
CLAUDE = "anthropic-messages:claude-sonnet-4-5"
GEMINI = "gemini-sdk:gemini-3-flash"
ENV_KEYS = (
    "ENVIRONMENT",
    "ENV",
    "K_SERVICE",
    "LLM_ALLOW_PAID_CALLS",
    "LLM_DAILY_BUDGET_USD",
    "LLM_DAILY_BUDGET_USD_ANTHROPIC",
    "LLM_HOURLY_CALL_CAP",
    "LLM_GUARD_EST_USD_PER_CALL",
    "LLM_GLOBAL_LEARNER_RESERVE_SHARE",
    "LLM_LEARNER_FAMILIES",
    "LLM_GUARD_SHADOW_RULES",
)


class FakeRedis:
    """No register_script: exercises the sequential path."""

    def __init__(self):
        self.d = {}

    def incr(self, k):
        self.d[k] = int(self.d.get(k, 0)) + 1
        return self.d[k]

    def incrby(self, k, n):
        self.d[k] = int(self.d.get(k, 0)) + n
        return self.d[k]

    def expire(self, k, s):
        return True

    def mget(self, keys):
        return [self.d.get(k) for k in keys]


def _fakeredis_scripted():
    fakeredis = pytest.importorskip("fakeredis")
    pytest.importorskip("lupa")
    return fakeredis.FakeRedis(server=fakeredis.FakeServer(), decode_responses=True)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setattr(sg, "_family_budget", lambda f: 0.0)
    sg.set_clock(lambda: NOW)
    sg._would_refuse_state.clear()
    yield
    sg.set_redis_factory(None)
    sg.set_clock(None)


@pytest.fixture(params=["sequential", "script"])
def redis(request):
    r = FakeRedis() if request.param == "sequential" else _fakeredis_scripted()
    sg.set_redis_factory(lambda: r)
    return r


def _usd(r, key):
    v = r.d.get(key) if isinstance(r, FakeRedis) else r.get(key)
    return int(v or 0)


GOOGLE_KEY = f"kielo:llmguard:usd:{B}"
ANTHROPIC_KEY = f"kielo:llmguard:anthropic:usd:{B}"


@pytest.mark.parametrize(
    "provider,pool",
    [
        (CLAUDE, "anthropic"),
        ("claude-opus-4-5", "anthropic"),
        ("anthropic", "anthropic"),
        (GEMINI, "google"),
        ("openai-chat:gemini-3-flash", "google"),
        ("jev", "google"),
        ("injected:text-generator@phase-d", "google"),
        ("", "google"),
    ],
)
def test_pool_for_provider(provider, pool):
    assert sg.pool_for_provider(provider) == pool


def test_default_pool_keeps_its_keys_and_anthropic_has_its_own(monkeypatch, redis):
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD", "10")
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD_ANTHROPIC", "10")
    monkeypatch.setenv("LLM_GUARD_EST_USD_PER_CALL", "0.5")
    sg.admit_paid_call("t", provider=GEMINI)
    sg.admit_paid_call("t", provider="")
    sg.admit_paid_call("t", provider="jev")
    sg.admit_paid_call("t", provider=CLAUDE)
    assert _usd(redis, GOOGLE_KEY) == 1_500_000
    assert _usd(redis, ANTHROPIC_KEY) == 500_000


def test_anthropic_spend_does_not_count_against_google(monkeypatch, redis):
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD", "1")
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD_ANTHROPIC", "100")
    monkeypatch.setenv("LLM_GUARD_EST_USD_PER_CALL", "0.5")
    for _ in range(20):
        sg.admit_paid_call("t", provider=CLAUDE)
    sg.record_actual_usd(30.0, provider=CLAUDE)
    sg.admit_paid_call("t", provider=GEMINI)
    sg.admit_paid_call("t", provider=GEMINI)
    with pytest.raises(sg.LLMBudgetExceeded) as ei:
        sg.admit_paid_call("t", provider=GEMINI)
    assert ei.value.pool == "google"
    assert _usd(redis, GOOGLE_KEY) == 1_000_000
    assert sg.session_headroom(provider=CLAUDE) == sg.HEADROOM_OK
    assert sg.session_headroom(provider=GEMINI) == sg.HEADROOM_GLOBAL_OVER


def test_google_spend_does_not_count_against_anthropic(monkeypatch, redis):
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD", "100")
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD_ANTHROPIC", "1")
    monkeypatch.setenv("LLM_GUARD_EST_USD_PER_CALL", "0.5")
    for _ in range(20):
        sg.admit_paid_call("t", provider=GEMINI)
    sg.admit_paid_call("t", provider=CLAUDE)
    sg.admit_paid_call("t", provider=CLAUDE)
    with pytest.raises(sg.LLMBudgetExceeded) as ei:
        sg.admit_paid_call("t", provider=CLAUDE)
    assert ei.value.pool == "anthropic" and ei.value.reason == "daily_budget"
    assert "rolling 24h anthropic LLM budget reached" in str(ei.value)
    assert _usd(redis, GOOGLE_KEY) == 10_000_000


def test_anthropic_unset_budget_is_uncapped_in_prod(monkeypatch, redis):
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD", "1")
    monkeypatch.setenv("LLM_GUARD_EST_USD_PER_CALL", "0.5")
    for _ in range(10):
        sg.admit_paid_call("t", provider=CLAUDE)
    assert _usd(redis, ANTHROPIC_KEY) == 0


def test_actual_usd_books_into_the_providers_pool(monkeypatch, redis):
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD", "10")
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD_ANTHROPIC", "10")
    monkeypatch.setenv("LLM_GUARD_EST_USD_PER_CALL", "0.002")
    sg.admit_paid_call("t", provider=CLAUDE)
    sg.record_actual_usd(0.502, provider=CLAUDE)
    sg.admit_paid_call("t", provider=GEMINI)
    sg.record_actual_usd(0.102, provider=GEMINI)
    sg.record_usd(1.0, provider=CLAUDE)
    sg.record_usd(2.0)
    assert _usd(redis, ANTHROPIC_KEY) == 1_502_000
    assert _usd(redis, GOOGLE_KEY) == 2_102_000


def test_anthropic_reserve_refuses_background_at_its_own_line(
    monkeypatch, redis, caplog
):
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD", "100")
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD_ANTHROPIC", "4")
    monkeypatch.setenv("LLM_GLOBAL_LEARNER_RESERVE_SHARE", "0.25")
    monkeypatch.setenv("LLM_LEARNER_FAMILIES", "chat")
    monkeypatch.setenv("LLM_GUARD_EST_USD_PER_CALL", "1")
    for _ in range(3):
        sg.admit_paid_call("t", provider=CLAUDE, family="bg")
    sg.admit_paid_call("t", provider=GEMINI, family="bg")
    with caplog.at_level("ERROR", logger=sg.logger.name):
        with pytest.raises(sg.LLMBudgetExceeded) as ei:
            sg.admit_paid_call("t", provider=CLAUDE, family="bg")
    assert ei.value.reason == "daily_budget_reserve" and ei.value.pool == "anthropic"
    assert sg.session_headroom("bg", provider=CLAUDE) == sg.HEADROOM_RESERVE
    assert sg.session_headroom("bg", provider=GEMINI) == sg.HEADROOM_OK
    sg.admit_paid_call("t", provider=CLAUDE, family="chat")
    (line,) = [
        r.getMessage() for r in caplog.records if "LLM_GUARD_REFUSED" in r.getMessage()
    ]
    assert "reason=daily_budget_reserve" in line
    assert "learner_waiting=false" in line
    assert "pool=anthropic" in line
    assert "rolling 24h anthropic LLM budget reserved" in line


def test_refusal_and_would_refuse_lines_carry_the_pool(monkeypatch, redis, caplog):
    monkeypatch.setenv("LLM_DAILY_BUDGET_USD", "1")
    monkeypatch.setenv("LLM_GLOBAL_LEARNER_RESERVE_SHARE", "0.5")
    monkeypatch.setenv("LLM_LEARNER_FAMILIES", "chat")
    monkeypatch.setenv("LLM_GUARD_EST_USD_PER_CALL", "0.5")
    sg.admit_paid_call("t", provider=GEMINI, family="chat")
    with caplog.at_level("ERROR", logger=sg.logger.name):
        with pytest.raises(sg.LLMBudgetExceeded):
            sg.admit_paid_call("t", provider="", family="bg")
        monkeypatch.setenv("LLM_GUARD_SHADOW_RULES", "daily_budget_reserve")
        sg.admit_paid_call("t", provider=GEMINI, family="bg")
    msgs = [r.getMessage() for r in caplog.records]
    (refused,) = [m for m in msgs if "LLM_GUARD_REFUSED" in m]
    (would,) = [m for m in msgs if "LLM_GUARD_WOULD_REFUSE" in m]
    assert "pool=google" in refused and "learner_waiting=false" in refused
    assert "rolling 24h google LLM budget" in refused
    assert "reason=daily_budget_reserve" in would and "pool=google" in would
    assert "learner_waiting=false" in would


def test_hourly_cap_stays_global_across_pools(monkeypatch, redis):
    monkeypatch.setenv("LLM_HOURLY_CALL_CAP", "3")
    sg.admit_paid_call("t", provider=CLAUDE)
    sg.admit_paid_call("t", provider=GEMINI)
    sg.admit_paid_call("t", provider=CLAUDE)
    with pytest.raises(sg.LLMBudgetExceeded) as ei:
        sg.admit_paid_call("t", provider=GEMINI)
    assert ei.value.reason == "hourly_cap"
