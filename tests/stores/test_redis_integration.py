# SPDX-License-Identifier: Apache-2.0
"""The whole library on real Postgres plus real Redis, including Redis going away."""

import os
import uuid

import pytest
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Qauth, QauthConfig, RequestContext
from qauth.errors import InvalidCredentials, InvalidToken
from qauth.identity.passwords import PasswordHasher
from qauth.stores.factory import build_stores

REDIS_URL = os.environ.get("QAUTH_TEST_REDIS_URL")
DEAD_URL = "redis://127.0.0.1:1/0"
pytestmark = pytest.mark.skipif(not REDIS_URL, reason="needs QAUTH_TEST_REDIS_URL")

PW = "Correct-horse-battery-9"
EMAIL = "ann@example.com"
HOME = RequestContext(ip="198.51.100.1")
Factory = async_sessionmaker[AsyncSession]


def make(clock, redis_url: str | None, prefix: str, **overrides) -> Qauth:  # type: ignore[no-untyped-def]
    config = QauthConfig(
        secret_key="k" * 32,
        product="test",
        clock=clock,
        redis_url=redis_url,
        redis_prefix=prefix,
        redis_cooldown=0,
        **overrides,
    )
    return Qauth(config, hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))


@pytest.fixture
def prefix() -> str:
    return f"qauth-it-{uuid.uuid4().hex}:"


async def test_login_revoke_and_logout_with_redis(
    clock, session_factory: Factory, prefix: str
) -> None:  # type: ignore[no-untyped-def]
    q = make(clock, REDIS_URL, prefix)
    assert q.stores.backend == "redis"
    redis = Redis.from_url(REDIS_URL)  # type: ignore[arg-type]
    async with session_factory() as s:
        await q.accounts.create_user(s, email=EMAIL, password=PW, must_change_password=False)
        pair = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).tokens
        principal = await q.sessions.authenticate(s, pair.access_token)
        assert await redis.exists(f"{prefix}sess:{pair.session_id.hex}")  # cached as active
        await q.sessions.logout(s, principal)
        tomb = await redis.get(f"{prefix}sess:{pair.session_id.hex}")
        assert tomb is not None and b"false" in tomb.lower()  # a revocation tombstone
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, pair.access_token)
    await redis.aclose()


async def test_a_revocation_made_with_redis_survives_redis_going_away(  # type: ignore[no-untyped-def]
    clock, session_factory: Factory, prefix: str
) -> None:
    with_redis = make(clock, REDIS_URL, prefix)
    async with session_factory() as s:
        await with_redis.accounts.create_user(
            s, email=EMAIL, password=PW, must_change_password=False
        )
        pair = (await with_redis.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).tokens
        principal = await with_redis.sessions.authenticate(s, pair.access_token)
        await with_redis.sessions.logout(s, principal)

        postgres_only = make(clock, None, prefix)  # same database, no Redis at all
        with pytest.raises(InvalidToken):
            await postgres_only.sessions.authenticate(s, pair.access_token)
        with pytest.raises(InvalidToken):
            await postgres_only.sessions.refresh(s, pair.refresh_token)


async def test_login_and_lockout_keep_working_when_redis_dies(  # type: ignore[no-untyped-def]
    clock, session_factory: Factory, prefix: str
) -> None:
    q = make(clock, REDIS_URL, prefix, login_attempts=3)
    async with session_factory() as s:
        await q.accounts.create_user(s, email=EMAIL, password=PW, must_change_password=False)
        before = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).tokens
        assert before

        q.stores = build_stores(DEAD_URL, cooldown=0)  # Redis disappears mid-flight
        during = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).tokens
        assert (await q.sessions.authenticate(s, during.access_token)).email == EMAIL
        assert (await q.sessions.authenticate(s, before.access_token)).email == EMAIL
        for _ in range(3):  # throttling falls back to Postgres
            with pytest.raises(InvalidCredentials):
                await q.sessions.login(s, email=EMAIL, password="wrong wrong wrong", ctx=HOME)
        with pytest.raises(InvalidCredentials):
            await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, during.access_token)
        await q.sessions.logout(s, principal)  # revoking works with Redis down
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, during.access_token)


async def test_a_session_revoked_while_redis_was_down_is_not_served_from_a_stale_cache(  # type: ignore[no-untyped-def]
    clock, session_factory: Factory, prefix: str
) -> None:
    """Redis holds an 'active' entry, goes down, the session is revoked (Redis cannot be told),
    Redis comes back with the stale entry: the revoked session must still be refused."""
    alive = make(clock, REDIS_URL, prefix)
    async with session_factory() as s:
        await alive.accounts.create_user(s, email=EMAIL, password=PW, must_change_password=False)
        pair = (await alive.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).tokens
        principal = await alive.sessions.authenticate(s, pair.access_token)  # cached as active

        broken = make(clock, DEAD_URL, prefix)  # a process that cannot reach Redis revokes it
        await broken.sessions.logout(s, principal)

        # Redis is back, still holding the stale "active" entry; the database says revoked
        with pytest.raises(InvalidToken):
            await alive.sessions.authenticate(s, pair.access_token)
