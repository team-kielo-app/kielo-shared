from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import pytest

from kielo_shared import db_replica
from kielo_shared.localization import support_locale_overrides as slo
from kielo_shared.middleware import support_locale_overrides as slo_mw


class _Row:
    def __init__(self, rid: str, sv: str, txt: str) -> None:
        self.resource_id = rid
        self.source_version = sv
        self.translated_text = txt


class _Result:
    def __init__(self, rows: list[_Row]) -> None:
        self._rows = rows

    def fetchall(self) -> list[_Row]:
        return self._rows


@pytest.mark.asyncio
async def test_concurrent_misses_run_one_query_and_keep_replica_healthy() -> None:
    slo.clear_prefetch_cache()
    calls = 0
    started = asyncio.Event()
    release = asyncio.Event()

    class _SlowSession:
        async def execute(self, statement, params=None):
            nonlocal calls
            calls += 1
            started.set()
            await release.wait()
            return _Result([_Row("Learn", "sv1", "Học")])

    @asynccontextmanager
    async def slow_factory():
        yield _SlowSession()

    replica = db_replica.Replica(
        "postgresql://r@replica:5432/db",
        factory_builder=lambda _url: slow_factory,
    )
    tasks = [
        asyncio.create_task(
            slo.prefetch_overrides_for_locale(slow_factory, "vi", replica=replica)
        )
        for _ in range(20)
    ]
    await started.wait()
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(*tasks)
    assert calls == 1
    assert replica.usable() is True
    assert all(r == {"Learn": ("sv1", "Học")} for r in results)
    slo.clear_prefetch_cache()


@pytest.mark.asyncio
async def test_prefetch_cache_is_bounded() -> None:
    slo.clear_prefetch_cache()

    class _Session:
        async def execute(self, statement, params=None):
            return _Result([])

    @asynccontextmanager
    async def factory():
        yield _Session()

    for i in range(slo._PREFETCH_CACHE_MAX_SIZE + 40):
        await slo.prefetch_overrides_for_locale(factory, f"x{i}")
    assert len(slo._prefetch_cache) <= slo._PREFETCH_CACHE_MAX_SIZE
    assert slo.PREFETCH_CACHE_TTL_SECONDS == 300.0
    assert slo.PREFETCH_CACHE_STALE_TTL_SECONDS == 1800.0
    slo.clear_prefetch_cache()


def test_middleware_keeps_strong_refs_to_background_tasks() -> None:
    assert isinstance(slo_mw._background_tasks, set)
