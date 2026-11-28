# SPDX-License-Identifier: Apache-2.0
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.models import KnownAddress, User
from qauth.upsert import touch


async def test_touch_inserts_then_updates_in_place(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    t0 = datetime(2030, 1, 1, tzinfo=UTC)
    async with session_factory() as s:
        user = User(email="a@example.com", created_at=t0)
        s.add(user)
        await s.commit()
        keys = {"user_id": user.id, "ip_hash": "h" * 64}
        await touch(s, KnownAddress, keys, last_success=t0)
        loaded = await s.get(KnownAddress, (user.id, "h" * 64))
        assert loaded is not None and loaded.last_success == t0
        await touch(s, KnownAddress, keys, last_success=t0 + timedelta(days=1))
        assert loaded.last_success == t0 + timedelta(days=1)  # the copy in the session is fresh
        await s.commit()
        assert (await s.execute(select(func.count()).select_from(KnownAddress))).scalar_one() == 1
