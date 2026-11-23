# SPDX-License-Identifier: Apache-2.0
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect
from sqlalchemy.ext.asyncio import AsyncEngine

from qauth.migrations import downgrade, migrate, upgrade
from qauth.models import Base

EXPECTED = {t.name for t in Base.metadata.sorted_tables}


def _tables(conn) -> set[str]:  # type: ignore[no-untyped-def]
    return set(inspect(conn).get_table_names())


async def test_migration_creates_every_model_table(raw_engine: AsyncEngine) -> None:
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        tables = await conn.run_sync(_tables)
    assert EXPECTED <= tables
    assert "qauth_alembic_version" in tables


async def test_models_and_migration_have_no_drift(raw_engine: AsyncEngine) -> None:
    await migrate(raw_engine)

    def diff(conn) -> list:  # type: ignore[no-untyped-def]
        ctx = MigrationContext.configure(
            conn,
            opts={
                "compare_type": True,
                "version_table": "qauth_alembic_version",
                "include_object": lambda o, n, t, r, c: (
                    not (t == "table" and not (n or "").startswith("qauth_"))
                ),
            },
        )
        return compare_metadata(ctx, Base.metadata)

    async with raw_engine.connect() as conn:
        assert await conn.run_sync(diff) == []


async def test_migrate_twice_is_a_noop(raw_engine: AsyncEngine) -> None:
    await migrate(raw_engine)
    await migrate(raw_engine)


async def test_downgrade_removes_tables(raw_engine: AsyncEngine) -> None:
    await migrate(raw_engine)
    async with raw_engine.begin() as conn:
        await conn.run_sync(downgrade, "base")
    async with raw_engine.connect() as conn:
        assert not (EXPECTED & await conn.run_sync(_tables))


async def test_migration_leaves_foreign_tables_alone(raw_engine: AsyncEngine) -> None:
    async with raw_engine.begin() as conn:
        await conn.exec_driver_sql("CREATE TABLE product_things (id integer primary key)")
    await migrate(raw_engine)
    async with raw_engine.begin() as conn:
        await conn.run_sync(downgrade, "base")
        assert "product_things" in await conn.run_sync(_tables)


async def test_upgrade_helper_usable_inside_a_product_transaction(
    raw_engine: AsyncEngine,
) -> None:
    async with raw_engine.begin() as conn:
        await conn.run_sync(upgrade)
    async with raw_engine.connect() as conn:
        assert EXPECTED <= await conn.run_sync(_tables)


async def test_batched_purge_removes_everything_across_slices(raw_engine: AsyncEngine) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import func, select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from qauth.batching import delete_batched
    from qauth.models import EphemeralKey

    await migrate(raw_engine)
    factory = async_sessionmaker(raw_engine, expire_on_commit=False)
    past = datetime(2020, 1, 1, tzinfo=UTC)
    async with factory() as s:
        s.add_all([EphemeralKey(key=f"k{i}", expires_at=past) for i in range(7)])
        await s.commit()
        assert await delete_batched(s, EphemeralKey, EphemeralKey.key, batch=3) == 7
        assert (await s.execute(select(func.count()).select_from(EphemeralKey))).scalar_one() == 0
