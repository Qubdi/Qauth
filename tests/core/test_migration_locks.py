# SPDX-License-Identifier: Apache-2.0
"""Migrations take a lock, keep one active signing key and leave the expected indexes."""

import asyncio
from datetime import timedelta

import pytest
from sqlalchemy import func, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from qauth.migrations import downgrade, migrate, upgrade
from qauth.models import (
    SigningKey,
)

PW = "Correct-horse-battery-9"
Factory = async_sessionmaker[AsyncSession]


# ---- DB-001: migrations take a lock ----


async def test_concurrent_migrations_take_turns(raw_engine: AsyncEngine) -> None:
    if raw_engine.dialect.name == "sqlite":
        pytest.skip("one in-memory connection: nothing to race")
    await asyncio.gather(migrate(raw_engine), migrate(raw_engine), migrate(raw_engine))
    async with raw_engine.connect() as conn:
        rows = (await conn.execute(text("SELECT version_num FROM qauth_alembic_version"))).all()
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    from qauth import migrations

    cfg = Config()
    cfg.set_main_option("script_location", str(migrations._DIR))
    assert [r[0] for r in rows] == [
        ScriptDirectory.from_config(cfg).get_current_head()
    ]  # one row, the newest


async def test_postgres_migration_waits_for_the_advisory_lock(raw_engine: AsyncEngine) -> None:
    if raw_engine.dialect.name != "postgresql":
        pytest.skip("advisory locks are a Postgres feature")
    from qauth.migrations import _LOCK_KEY

    async with raw_engine.connect() as holder:
        await holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": _LOCK_KEY})
        task = asyncio.create_task(migrate(raw_engine))
        await asyncio.sleep(1)
        assert not task.done()  # waiting for the lock
        await holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _LOCK_KEY})
        await asyncio.wait_for(task, 30)


# ---- DB-022: one active signing key ----


async def test_two_active_signing_keys_cannot_exist(  # type: ignore[no-untyped-def]
    session_factory: Factory, make_qauth, clock
) -> None:
    q = make_qauth()
    async with session_factory() as s:
        await q.keys.ring(s)
        s.add(SigningKey(kid="second", private_enc="x", active=True, created_at=clock()))
        with pytest.raises(IntegrityError):
            await s.commit()
        await s.rollback()
        await q.keys.rotate(s)
        active = (
            await s.execute(select(func.count()).select_from(SigningKey).where(SigningKey.active))
        ).scalar_one()
        assert active == 1


async def test_migration_0003_keeps_the_newest_of_several_active_keys(  # type: ignore[no-untyped-def]
    raw_engine: AsyncEngine, clock
) -> None:
    async with raw_engine.begin() as conn:
        await conn.run_sync(upgrade, "0002")
        for kid, day in (("a", 1), ("b", 3), ("c", 2)):
            await conn.execute(
                text(
                    "INSERT INTO qauth_signing_keys (kid, private_enc, active, created_at) "
                    "VALUES (:k, 'x', :t, :c)"
                ),
                {"k": kid, "t": True, "c": clock() + timedelta(days=day)},
            )
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        active = (await conn.execute(text("SELECT kid FROM qauth_signing_keys WHERE active"))).all()
    assert [r[0] for r in active] == ["b"]
    async with raw_engine.begin() as conn:
        await conn.run_sync(lambda c: downgrade(c, "0002", allow_data_loss=True))


# ---- DB-009 / DB-010: already indexed ----


async def test_client_id_lookups_are_indexed(session_factory: Factory) -> None:
    async with session_factory() as s:
        conn = await s.connection()
        names = await conn.run_sync(
            lambda c: {
                (t, i["name"])
                for t in ("qauth_project_members", "qauth_project_mfa")
                for i in inspect(c).get_indexes(t)
            }
        )
    assert ("qauth_project_members", "ix_qauth_project_members_client") in names
    assert ("qauth_project_mfa", "ix_qauth_project_mfa_client") in names
