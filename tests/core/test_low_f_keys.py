# SPDX-License-Identifier: Apache-2.0
"""Audit Low fixes: SRV-044, SRV-045, SRV-300 (key store)."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from qauth.crypto import SecretBox
from qauth.errors import AuthError, NotFound
from qauth.keys import KeyStore
from qauth.models import InstanceSetting


def store() -> KeyStore:
    return KeyStore(SecretBox("s" * 32), "qauth-test", lambda: datetime(2030, 1, 1, tzinfo=UTC))


async def test_first_key_does_not_commit_pending_work(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    ks = store()
    async with session_factory() as s:
        s.add(InstanceSetting(key="srv044", value={}))
        await ks.ring(s)  # makes the first key while the caller has work pending
        await s.rollback()
    async with session_factory() as s:
        assert (
            await s.execute(select(InstanceSetting).where(InstanceSetting.key == "srv044"))
        ).first() is None


async def test_retire_reads_active_flag_from_database(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    a, b = store(), store()
    async with session_factory() as s:
        old = (await a.ring(s)).active
        new = await b.rotate(s)  # a's cache still thinks `old` is active
        with pytest.raises(AuthError):
            await a.retire(s, new)
        await a.retire(s, old)
        with pytest.raises(NotFound):
            await a.retire(s, "nope")


async def test_reload_decrypts_each_key_once(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    ks = store()
    calls = 0
    real = ks._box.decrypt

    def counting(blob: str) -> str:
        nonlocal calls
        calls += 1
        return real(blob)

    ks._box.decrypt = counting  # type: ignore[method-assign]
    async with session_factory() as s:
        await ks.ring(s)
        await ks.reload(s)
        await ks.reload(s)
    assert calls <= 1
