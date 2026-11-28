# SPDX-License-Identifier: Apache-2.0
import os
from collections.abc import AsyncIterator

import pytest
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

POSTGRES_URL = os.environ.get("QAUTH_TEST_POSTGRES_URL")
REDIS_URL = os.environ.get("QAUTH_TEST_REDIS_URL")

BACKENDS = ["sqlite"] + (["postgres"] if POSTGRES_URL else [])


@pytest.fixture(params=BACKENDS)
async def raw_engine(request: pytest.FixtureRequest) -> AsyncIterator[AsyncEngine]:
    """An empty database on each available backend (SQLite always, Postgres when configured)."""
    if request.param == "sqlite":
        engine = create_async_engine(
            "sqlite+aiosqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
        )
    else:
        assert POSTGRES_URL
        # the fixture drops the whole public schema: never run it against a database that is not a test one
        assert POSTGRES_URL.rsplit("/", 1)[-1].split("?")[0].endswith("_test"), (
            "QAUTH_TEST_POSTGRES_URL must name a database whose name ends with _test"
        )
        engine = create_async_engine(POSTGRES_URL)
        async with engine.begin() as conn:
            await conn.exec_driver_sql("DROP SCHEMA public CASCADE")
            await conn.exec_driver_sql("CREATE SCHEMA public")
    yield engine
    await engine.dispose()


@pytest.fixture
async def session_factory(raw_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Migrated database with a session factory (commits are real, as in production)."""
    from qauth.migrations import migrate

    await migrate(raw_engine)
    return async_sessionmaker(raw_engine, expire_on_commit=False)


class FakeClock:
    """A clock tests can move: `clock.advance(seconds=...)`."""

    def __init__(self) -> None:
        from datetime import UTC, datetime

        self.now = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)

    def __call__(self):  # type: ignore[no-untyped-def]
        return self.now

    def advance(self, **kwargs: float) -> None:
        from datetime import timedelta

        self.now += timedelta(**kwargs)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make_qauth(clock: FakeClock):  # type: ignore[no-untyped-def]
    """Build a Qauth with a fake clock, in-memory stores and a cheap password hasher."""
    from qauth import Qauth, QauthConfig
    from qauth.identity.passwords import PasswordHasher
    from qauth.stores import (
        MemoryEphemeralStore,
        MemoryThrottleStore,
        NullRevocationCache,
    )
    from qauth.stores.factory import Stores

    def build(**overrides):  # type: ignore[no-untyped-def]
        mailer = overrides.pop("mailer", None)
        stores = overrides.pop("stores", None) or Stores(
            MemoryThrottleStore(), MemoryEphemeralStore(), NullRevocationCache(), "memory"
        )
        if overrides.get("setup_token") is None:
            overrides.setdefault("allow_open_bootstrap", True)  # most tests start from a bare setup
        overrides.setdefault(
            "public_config_cache_seconds", 0
        )  # tests read a setting they just changed
        overrides.setdefault("key_activation_delay", 0)  # tests sign with a new key at once
        overrides.setdefault("sink_commit_lag_seconds", 0)  # tests deliver what they just wrote
        config = QauthConfig(secret_key="k" * 32, product="test", clock=clock, **overrides)
        return Qauth(
            config,
            stores=stores,
            hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1),
            mailer=mailer,
        )

    return build


@pytest.fixture
def q(make_qauth):  # type: ignore[no-untyped-def]
    return make_qauth()
