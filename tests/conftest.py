# SPDX-License-Identifier: Apache-2.0
import os
from collections.abc import AsyncIterator

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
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
        engine = create_async_engine(POSTGRES_URL)
        async with engine.begin() as conn:
            await conn.exec_driver_sql("DROP SCHEMA public CASCADE")
            await conn.exec_driver_sql("CREATE SCHEMA public")
    yield engine
    await engine.dispose()
