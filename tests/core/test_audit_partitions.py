# SPDX-License-Identifier: Apache-2.0
"""DB-073: the audit log is partitioned by month on Postgres (migration 0024, operations/audit_partitions.py)."""

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from qauth.migrations import downgrade, migrate, upgrade

INSERT = text(
    "INSERT INTO qauth_audit_log (id, occurred_at, event, outcome, product, scope_type, scope_id, actor_type,"
    " actor_id, actor_email, target_type, target_id, ip, user_agent, request_id, details, realm_id)"
    " VALUES (:i, :t, 'e', 'success', '', '', '', '', '', '', '', '', '', '', '', :d, :r)"
)


def _row(i: int, when: datetime) -> dict[str, object]:
    return {"i": i, "t": when, "d": json.dumps({}), "r": uuid.UUID(int=1)}


async def _partitions(conn) -> list[str]:  # type: ignore[no-untyped-def]
    rows = await conn.execute(
        text(
            "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
            "WHERE i.inhparent = 'qauth_audit_log'::regclass ORDER BY 1"
        )
    )
    return [r[0] for r in rows]


async def test_migration_0024_partitions_the_log_keeps_every_row_and_reverses(
    raw_engine: AsyncEngine,
) -> None:
    if raw_engine.dialect.name != "postgresql":
        pytest.skip("partitions are a Postgres feature")
    now = datetime.now(UTC)
    old = now - timedelta(days=130)
    async with raw_engine.begin() as conn:
        await conn.run_sync(upgrade, "0023")
        for i, when in enumerate((old, old + timedelta(days=40), now), start=1):
            await conn.execute(INSERT, _row(i, when))
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM qauth_audit_log"))).scalar_one() == 3
        parts = await _partitions(conn)
        assert "qauth_audit_log_default" in parts
        assert f"qauth_audit_log_p{old:%Y%m}" in parts and f"qauth_audit_log_p{now:%Y%m}" in parts
        future = now.replace(day=1) + timedelta(days=95)
        assert f"qauth_audit_log_p{future:%Y%m}" in parts  # months ahead exist
        pk = (
            await conn.execute(
                text(
                    "SELECT string_agg(a.attname, ',' ORDER BY a.attnum) FROM pg_index x JOIN pg_attribute a "
                    "ON a.attrelid = x.indrelid AND a.attnum = ANY(x.indkey) "
                    "WHERE x.indrelid = 'qauth_audit_log'::regclass AND x.indisprimary"
                )
            )
        ).scalar_one()
        assert pk == "id,occurred_at"
        names = {
            r[0]
            for r in await conn.execute(
                text("SELECT indexname FROM pg_indexes WHERE tablename = 'qauth_audit_log'")
            )
        }
        assert {
            "ix_qauth_audit_realm",
            "ix_qauth_audit_identifier",
            "ix_qauth_audit_event_time",
        } <= names
    async with raw_engine.begin() as conn:  # the sequence goes on from where it was
        await conn.execute(text("SELECT setval('qauth_audit_log_id_seq', 3)"))
        nxt = (await conn.execute(text("SELECT nextval('qauth_audit_log_id_seq')"))).scalar_one()
        assert nxt == 4
    async with raw_engine.begin() as conn:
        await conn.run_sync(downgrade, "0023")
    async with raw_engine.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM qauth_audit_log"))).scalar_one() == 3
        assert (
            await conn.execute(
                text("SELECT relkind::text FROM pg_class WHERE relname = 'qauth_audit_log'")
            )
        ).scalar_one() == "r"
    await migrate(raw_engine)  # and up again
    async with raw_engine.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM qauth_audit_log"))).scalar_one() == 3


async def test_ensure_makes_the_coming_months_moves_default_rows_and_drop_removes_old_months(  # type: ignore[no-untyped-def]
    make_qauth, session_factory, clock
) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession

    q = make_qauth()
    async with session_factory() as s:
        s: AsyncSession
        if s.get_bind().dialect.name != "postgresql":
            assert await q.audit_partitions.ensure(s) == 0  # SQLite: nothing to do
            assert await q.audit_partitions.maintain(s) == {}
            return
        base = clock()
        assert (
            await q.audit_partitions.ensure(s) >= 1
        )  # the clock is years away from the months the migration made
        await s.commit()
        assert await q.audit_partitions.ensure(s) == 0
        # a year on: new months are needed, and a row that arrived early sits in the default partition
        clock.advance(days=400)
        late = clock() + timedelta(days=10)
        await s.execute(INSERT, _row(1000, late))
        await s.commit()
        assert (
            await s.execute(text("SELECT count(*) FROM qauth_audit_log_default"))
        ).scalar_one() == 1
        made = await q.audit_partitions.ensure(s)
        await s.commit()
        assert made >= 4
        assert (
            await s.execute(text("SELECT count(*) FROM qauth_audit_log_default"))
        ).scalar_one() == 0
        assert (
            await s.execute(text("SELECT count(*) FROM qauth_audit_log WHERE id = 1000"))
        ).scalar_one() == 1
        assert await q.audit_partitions.ensure(s) == 0  # and it is idempotent
        # months that ended before the cutoff go
        before = len(await q.audit_partitions.existing(s))
        dropped = await q.audit_partitions.drop_before(s, clock() - timedelta(days=60))
        await s.commit()
        assert dropped >= 1 and len(await q.audit_partitions.existing(s)) == before - dropped
        assert base < clock()
