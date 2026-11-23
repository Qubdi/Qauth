# SPDX-License-Identifier: Apache-2.0
"""One suite, run against every store implementation, so they cannot drift apart."""

import asyncio
import os
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.stores import (
    CachedSession,
    DbEphemeralStore,
    DbThrottleStore,
    EphemeralStore,
    LocalRevocationCache,
    MemoryEphemeralStore,
    MemoryThrottleStore,
    NullRevocationCache,
    ThrottleStore,
)

T0 = datetime(2030, 1, 1, tzinfo=UTC)


def sec(n: int) -> timedelta:
    return timedelta(seconds=n)


@dataclass
class Bundle:
    kind: str
    throttle: ThrottleStore
    ephemeral: EphemeralStore
    factory: async_sessionmaker[AsyncSession]

    async def fail(
        self, key: str, now: datetime, *, limit: int = 3, window: int = 60, lockout: int = 300
    ):  # type: ignore[no-untyped-def]
        async with self.factory() as s:
            r = await self.throttle.fail(
                s, key, limit=limit, window=window, lockout=lockout, now=now
            )
            await s.commit()
            return r

    async def check(self, key: str, now: datetime) -> datetime | None:
        async with self.factory() as s:
            return await self.throttle.check(s, key, now)

    async def hit(self, key: str, now: datetime, window: int = 60) -> int:
        async with self.factory() as s:
            n = await self.throttle.hit(s, key, window=window, now=now)
            await s.commit()
            return n

    async def reset(self, key: str) -> None:
        async with self.factory() as s:
            await self.throttle.reset(s, key)
            await s.commit()

    async def claim(self, key: str, now: datetime, ttl: int = 30) -> bool:
        async with self.factory() as s:
            ok = await self.ephemeral.claim(s, key, ttl=ttl, now=now)
            await s.commit()
            return ok


REDIS_URL = os.environ.get("QAUTH_TEST_REDIS_URL")
KINDS = ["memory", "db"] + (["redis"] if REDIS_URL else [])


@pytest.fixture(params=KINDS)
async def stores(
    request: pytest.FixtureRequest, session_factory: async_sessionmaker[AsyncSession]
) -> AsyncIterator[Bundle]:
    if request.param == "memory":
        yield Bundle("memory", MemoryThrottleStore(), MemoryEphemeralStore(), session_factory)
    elif request.param == "db":
        yield Bundle("db", DbThrottleStore(), DbEphemeralStore(), session_factory)
    else:
        from redis.asyncio import Redis

        from qauth.stores.redis_store import RedisEphemeralStore, RedisThrottleStore

        client = Redis.from_url(REDIS_URL)  # type: ignore[arg-type]
        prefix = f"qauth-test-{uuid.uuid4().hex}:"
        yield Bundle(
            "redis",
            RedisThrottleStore(client, prefix),
            RedisEphemeralStore(client, prefix),
            session_factory,
        )
        await client.aclose()


async def test_failures_below_the_limit_do_not_lock(stores: Bundle) -> None:
    r1 = await stores.fail("k", T0)
    r2 = await stores.fail("k", T0 + sec(1))
    assert (r1.count, r2.count) == (1, 2)
    assert r1.locked_until is None and r2.locked_until is None
    assert await stores.check("k", T0 + sec(2)) is None


async def test_reaching_the_limit_locks_until_lockout_ends(stores: Bundle) -> None:
    for i in range(2):
        await stores.fail("k", T0 + sec(i))
    third = await stores.fail("k", T0 + sec(2))
    assert third.count == 3 and third.locked_until == T0 + sec(2) + sec(300)
    assert await stores.check("k", T0 + sec(100)) == third.locked_until
    assert await stores.check("k", T0 + sec(302)) is None  # lock ended


async def test_a_failure_while_locked_does_not_extend_the_lock(stores: Bundle) -> None:
    for i in range(3):
        locked = (await stores.fail("k", T0 + sec(i))).locked_until
    again = await stores.fail("k", T0 + sec(50))
    assert again.locked_until == locked and again.count == 4


async def test_counting_restarts_after_a_lock_and_after_a_window(stores: Bundle) -> None:
    for i in range(3):
        await stores.fail("k", T0 + sec(i))
    after_lock = await stores.fail("k", T0 + sec(400))
    assert after_lock.count == 1 and after_lock.locked_until is None
    await stores.fail("w", T0)
    fresh = await stores.fail("w", T0 + sec(61))  # window of 60s passed
    assert fresh.count == 1


async def test_reset_clears_counts_and_locks(stores: Bundle) -> None:
    for i in range(3):
        await stores.fail("k", T0 + sec(i))
    await stores.reset("k")
    assert await stores.check("k", T0 + sec(3)) is None
    assert (await stores.fail("k", T0 + sec(4))).count == 1
    await stores.reset("never-existed")  # harmless


async def test_keys_are_independent(stores: Bundle) -> None:
    for i in range(3):
        await stores.fail("a", T0 + sec(i))
    assert await stores.check("a", T0 + sec(3)) is not None
    assert await stores.check("b", T0 + sec(3)) is None


async def test_hit_counts_inside_a_window_and_restarts_after(stores: Bundle) -> None:
    assert [await stores.hit("r", T0 + sec(i)) for i in range(3)] == [1, 2, 3]
    assert await stores.hit("r", T0 + sec(61)) == 1
    assert await stores.check("r", T0 + sec(62)) is None  # hit never locks


async def test_claim_is_held_for_its_ttl(stores: Bundle) -> None:
    assert await stores.claim("mfa:1", T0) is True
    assert await stores.claim("mfa:1", T0 + sec(10)) is False
    assert await stores.claim("mfa:2", T0 + sec(10)) is True
    assert await stores.claim("mfa:1", T0 + sec(31)) is True  # ttl of 30s passed


async def test_concurrent_failures_are_all_counted(stores: Bundle) -> None:
    async with stores.factory() as s:
        if stores.kind == "db" and s.bind.dialect.name == "sqlite":  # type: ignore[union-attr]
            pytest.skip("SQLite test engine shares one connection; needs real Postgres")
    results = await asyncio.gather(
        *(stores.fail("c", T0, limit=100) for _ in range(20)), return_exceptions=True
    )
    assert not [r for r in results if isinstance(r, Exception)]
    assert sorted(r.count for r in results) == list(range(1, 21))  # type: ignore[union-attr]


async def test_concurrent_claims_have_one_winner(stores: Bundle) -> None:
    async with stores.factory() as s:
        if stores.kind == "db" and s.bind.dialect.name == "sqlite":  # type: ignore[union-attr]
            pytest.skip("SQLite test engine shares one connection; needs real Postgres")
    results = await asyncio.gather(*(stores.claim("once", T0) for _ in range(10)))
    assert results.count(True) == 1


async def test_db_ephemeral_purge_removes_only_expired(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    store = DbEphemeralStore()
    async with session_factory() as s:
        await store.claim(s, "old", ttl=10, now=T0)
        await store.claim(s, "new", ttl=1000, now=T0)
        await s.commit()
        assert await store.purge(s, T0 + sec(100)) == 1
        await s.commit()
        assert await store.claim(s, "new", ttl=10, now=T0 + sec(100)) is False
        assert await store.claim(s, "old", ttl=10, now=T0 + sec(100)) is True


# ---- revocation caches ----

SID = uuid.uuid4()
ENTRY = CachedSession(uuid.uuid4(), 0, True)


async def test_null_cache_never_hits() -> None:
    cache = NullRevocationCache()
    await cache.put(SID, ENTRY, 60)
    assert await cache.get(SID) is None


async def test_local_cache_is_off_by_default() -> None:
    cache = LocalRevocationCache()
    await cache.put(SID, ENTRY, 60)
    assert await cache.get(SID) is None  # strict: nothing cached unless asked


async def test_local_cache_serves_then_evicts_on_revoke() -> None:
    cache = LocalRevocationCache(max_ttl=30)
    await cache.put(SID, ENTRY, 60)
    assert await cache.get(SID) == ENTRY
    await cache.revoke([SID], 60)
    assert await cache.get(SID) is None


async def test_local_cache_entries_expire() -> None:
    cache = LocalRevocationCache(max_ttl=1)
    await cache.put(SID, ENTRY, 60)
    await asyncio.sleep(1.1)
    assert await cache.get(SID) is None


async def test_memory_stores_drop_keys_nobody_will_read_again() -> None:
    throttle, eph = MemoryThrottleStore(), MemoryEphemeralStore()
    for i in range(1500):
        await throttle.hit(None, f"k{i}", window=60, now=T0)  # type: ignore[arg-type]
        await eph.claim(None, f"e{i}", ttl=60, now=T0)  # type: ignore[arg-type]
    later = T0 + timedelta(days=3)
    for i in range(1000):
        await throttle.hit(None, f"n{i}", window=60, now=later)  # type: ignore[arg-type]
        await eph.claim(None, f"m{i}", ttl=60, now=later)  # type: ignore[arg-type]
    assert len(throttle._state) <= 1000 + 10 and len(eph._until) <= 1000 + 10
