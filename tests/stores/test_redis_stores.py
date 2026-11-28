# SPDX-License-Identifier: Apache-2.0
"""Redis-specific behavior: outages, tombstones and the factory. The shared behavior suite in
test_stores.py already runs against Redis when QAUTH_TEST_REDIS_URL is set."""

import os
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.stores import (
    CachedSession,
    DbEphemeralStore,
    DbThrottleStore,
    NullRevocationCache,
)
from qauth.stores.factory import build_stores

REDIS_URL = os.environ.get("QAUTH_TEST_REDIS_URL")
DEAD_URL = "redis://127.0.0.1:1/0"  # nothing listens here
T0 = datetime(2030, 1, 1, tzinfo=UTC)
needs_redis = pytest.mark.skipif(not REDIS_URL, reason="needs QAUTH_TEST_REDIS_URL")


def test_no_redis_url_gives_postgres_stores() -> None:
    stores = build_stores(None)
    assert stores.backend == "postgres"
    assert isinstance(stores.throttle, DbThrottleStore)
    assert isinstance(stores.ephemeral, DbEphemeralStore)
    assert isinstance(stores.revocation, NullRevocationCache)


def test_redis_url_gives_redis_stores_with_fallback() -> None:
    from qauth.stores.redis_store import (
        FallbackEphemeralStore,
        FallbackThrottleStore,
        RedisRevocationCache,
    )

    stores = build_stores(DEAD_URL)
    assert stores.backend == "redis"
    assert isinstance(stores.throttle, FallbackThrottleStore)
    assert isinstance(stores.ephemeral, FallbackEphemeralStore)
    assert isinstance(stores.revocation, RedisRevocationCache)


async def test_throttle_falls_back_to_postgres_when_redis_is_down(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    stores = build_stores(DEAD_URL, cooldown=60)
    async with session_factory() as s:
        for _ in range(3):
            r = await stores.throttle.fail(s, "k", limit=3, window=60, lockout=300, now=T0)
            await s.commit()
        assert r.locked_until is not None  # counted and locked, using Postgres
        assert await stores.throttle.check(s, "k", T0) is not None
        assert await stores.throttle.hit(s, "h", window=60, now=T0) == 1
        await stores.throttle.reset(s, "k")
        await s.commit()
        assert await stores.throttle.check(s, "k", T0) is None
        assert await stores.ephemeral.claim(s, "e", ttl=30, now=T0) is True
        assert await stores.ephemeral.claim(s, "e", ttl=30, now=T0) is False


async def test_revocation_cache_misses_instead_of_failing_when_redis_is_down() -> None:
    cache = build_stores(DEAD_URL).revocation
    sid = uuid.uuid4()
    await cache.put(sid, CachedSession(uuid.uuid4(), 0, True), 60)  # must not raise
    assert await cache.get(sid) is None  # a miss means: ask the database


async def test_failed_revoke_bypasses_the_cache_so_nothing_stale_is_served() -> None:
    from redis.asyncio import Redis

    from qauth.stores.redis_store import RedisRevocationCache

    cache = RedisRevocationCache(Redis.from_url(DEAD_URL), max_ttl=30)
    await cache.revoke([uuid.uuid4()], 60)  # Redis is down: must not raise
    assert cache._bypassed()


@needs_redis
async def test_revocation_cache_roundtrip_and_tombstone() -> None:
    from redis.asyncio import Redis

    from qauth.stores.redis_store import RedisRevocationCache

    client = Redis.from_url(REDIS_URL)  # type: ignore[arg-type]
    cache = RedisRevocationCache(client, f"qauth-test-{uuid.uuid4().hex}:", max_ttl=30)
    sid, user = uuid.uuid4(), uuid.uuid4()
    assert await cache.get(sid) is None
    await cache.put(sid, CachedSession(user, 2, True), 600)
    assert await cache.get(sid) == CachedSession(user, 2, True)
    await cache.revoke([sid], 60)
    revoked = await cache.get(sid)
    assert revoked is not None and revoked.active is False
    # a stale "active" put from a request that read the database earlier cannot undo the revoke
    await cache.put(sid, CachedSession(user, 2, True), 600)
    again = await cache.get(sid)
    assert again is not None and again.active is False
    await client.aclose()


@needs_redis
async def test_revocation_entries_get_a_short_ttl() -> None:
    from redis.asyncio import Redis

    from qauth.stores.redis_store import RedisRevocationCache

    client = Redis.from_url(REDIS_URL)  # type: ignore[arg-type]
    prefix = f"qauth-test-{uuid.uuid4().hex}:"
    cache = RedisRevocationCache(client, prefix, max_ttl=30)
    sid = uuid.uuid4()
    await cache.put(sid, CachedSession(uuid.uuid4(), 0, True), 86400)
    ttl = await client.ttl(f"{prefix}sess:{sid.hex}")
    assert 0 < ttl <= 30  # capped, so a stale allow can never outlive the cap
    await client.aclose()


@needs_redis
async def test_lock_set_while_redis_was_down_is_cleared_by_reset(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    from redis.asyncio import Redis

    from qauth.stores.redis_store import FallbackThrottleStore, RedisThrottleStore

    client = Redis.from_url(REDIS_URL)  # type: ignore[arg-type]
    prefix = f"qauth-test-{uuid.uuid4().hex}:"
    db = DbThrottleStore()
    async with session_factory() as s:
        for _ in range(3):  # locked in Postgres only
            await db.fail(s, "k", limit=3, window=60, lockout=300, now=T0)
        await s.commit()
        store = FallbackThrottleStore(RedisThrottleStore(client, prefix), db)
        await store.reset(s, "k")
        await s.commit()
        assert await db.check(s, "k", T0) is None
    await client.aclose()


async def test_a_reset_redis_missed_is_retried_when_it_answers(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    from redis.exceptions import RedisError

    from qauth.stores.redis_store import FallbackThrottleStore

    class Flaky:
        down, resets = True, []  # type: ignore[var-annotated]

        async def reset(self, session, key):  # type: ignore[no-untyped-def]
            if self.down:
                raise RedisError("down")
            self.resets.append(key)

        async def check(self, session, key, now):  # type: ignore[no-untyped-def]
            return None

    primary, db = Flaky(), DbThrottleStore()
    store = FallbackThrottleStore(primary, db, cooldown=0)  # type: ignore[arg-type]
    async with session_factory() as s:
        await store.reset(s, "k")
        assert primary.resets == []
        primary.down = False
        await store.check(s, "k", T0)
        assert primary.resets == ["k"]


class _Dead:
    """A Redis stand-in that fails every call."""

    async def claim(self, *a, **k):  # type: ignore[no-untyped-def]
        from redis.exceptions import RedisError

        raise RedisError("down")


class _Empty:
    """A Redis that was flushed: knows nothing, claims everything."""

    async def claim(self, session, key, *, ttl, now):  # type: ignore[no-untyped-def]
        return True


async def test_a_flushed_redis_cannot_make_a_used_claim_claimable_again(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    from qauth.stores.redis_store import FallbackEphemeralStore

    db = DbEphemeralStore()
    store = FallbackEphemeralStore(_Empty(), db)  # type: ignore[arg-type]
    async with session_factory() as s:
        assert await store.claim(s, "code:1", ttl=60, now=T0) is True
        await s.commit()
        assert (
            await store.claim(s, "code:1", ttl=60, now=T0) is False
        )  # Redis forgot, Postgres did not
        await s.commit()
    down = FallbackEphemeralStore(_Dead(), db, cooldown=0)  # type: ignore[arg-type]
    async with session_factory() as s:
        assert await down.claim(s, "code:1", ttl=60, now=T0) is False


async def test_locks_are_seen_in_both_stores_around_an_outage(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    from redis.exceptions import RedisError

    from qauth.stores.base import FailResult
    from qauth.stores.redis_store import FallbackThrottleStore

    class Redis:
        down = False
        lock = None

        async def check(self, session, key, now):  # type: ignore[no-untyped-def]
            if self.down:
                raise RedisError("down")
            return self.lock

        async def fail(self, session, key, **kw):  # type: ignore[no-untyped-def]
            if self.down:
                raise RedisError("down")
            self.lock = datetime(2030, 1, 1, 0, 5, tzinfo=UTC)
            return FailResult(3, self.lock)

        async def reset(self, session, key):  # type: ignore[no-untyped-def]
            self.lock = None

    redis, db = Redis(), DbThrottleStore()
    store = FallbackThrottleStore(redis, db, cooldown=0)  # type: ignore[arg-type]
    async with session_factory() as s:
        await store.fail(s, "a", limit=3, window=60, lockout=300, now=T0)  # locked in Redis
        redis.down = True
        assert await store.check(s, "a", T0) is not None  # Redis is out: its lock is still honoured
        for _ in range(3):  # a different key locks in Postgres only
            await store.fail(s, "b", limit=3, window=60, lockout=300, now=T0)
        await s.commit()
        redis.down, redis.lock = False, None  # Redis is back and knows nothing of "b"
        assert await store.check(s, "b", T0) is not None  # the Postgres lock still counts
        assert await store.check(s, "other", T0) is None


async def test_a_reset_made_by_another_copy_lifts_a_remembered_lock(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """SRV-342: while Redis answers, its answer wins over what this process remembers."""
    from qauth.stores.base import FailResult
    from qauth.stores.redis_store import FallbackThrottleStore

    class Redis:
        lock = None

        async def check(self, session, key, now):  # type: ignore[no-untyped-def]
            return self.lock

        async def fail(self, session, key, **kw):  # type: ignore[no-untyped-def]
            self.lock = datetime(2030, 1, 1, 0, 5, tzinfo=UTC)
            return FailResult(3, self.lock)

    redis = Redis()
    store = FallbackThrottleStore(redis, DbThrottleStore(), cooldown=0)  # type: ignore[arg-type]
    async with session_factory() as s:
        await store.fail(s, "a", limit=3, window=60, lockout=300, now=T0)
        assert await store.check(s, "a", T0) is not None
        redis.lock = None  # another copy's admin reset cleared it in Redis
        assert await store.check(s, "a", T0) is None
