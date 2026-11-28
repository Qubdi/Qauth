# SPDX-License-Identifier: Apache-2.0
"""Postgres-only checks of the E2-core database fixes: SRV-365, DB-023, DB-323, DB-324."""

import asyncio
import uuid

import pytest
from sqlalchemy import text

from qauth.stores.db import DbEphemeralStore


def _pg(engine):  # type: ignore[no-untyped-def]
    if engine.dialect.name != "postgresql":
        pytest.skip("Postgres only")


async def test_a_held_touch_claim_does_not_lock_the_row_for_other_requests(
    raw_engine, session_factory, clock
) -> None:  # type: ignore[no-untyped-def]
    """SRV-365: claim() on a live claim reads without FOR UPDATE; a due claim is won once."""
    _pg(raw_engine)
    store = DbEphemeralStore()
    async with session_factory() as a, session_factory() as b:
        assert await store.claim(a, "touch:x", ttl=300, now=clock()) is True
        await a.commit()
        # request A keeps its transaction open after a refused claim: it must hold no lock
        assert await store.claim(a, "touch:x", ttl=300, now=clock()) is False
        # B's claim on the same (still held) row must not wait for A's transaction
        assert await asyncio.wait_for(store.claim(b, "touch:x", ttl=300, now=clock()), 2) is False
        # once due, exactly one of two concurrent claims wins
        clock.advance(seconds=301)
        await a.rollback()
        await b.rollback()
        first = await store.claim(a, "touch:x", ttl=300, now=clock())
        second = asyncio.create_task(store.claim(b, "touch:x", ttl=300, now=clock()))
        await asyncio.sleep(0.3)
        assert not second.done()  # a due claim does lock: B waits for A's commit...
        await a.commit()
        assert (first, await asyncio.wait_for(second, 5)) == (
            True,
            False,
        )  # ...and then sees it held
        await b.commit()


async def test_audit_row_estimate_of_a_partitioned_parent_sums_its_partitions(
    raw_engine, session_factory, make_qauth
) -> None:  # type: ignore[no-untyped-def]
    """DB-023"""
    _pg(raw_engine)
    from qauth.operations import ops

    q = make_qauth()
    async with raw_engine.begin() as conn:
        parts = (
            await conn.execute(
                text(
                    "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
                    "WHERE i.inhparent = 'qauth_audit_log'::regclass LIMIT 1"
                )
            )
        ).scalar_one()
    async with session_factory() as s:
        parent = (
            await s.execute(
                text("SELECT reltuples FROM pg_class WHERE relname = 'qauth_audit_log'")
            )
        ).scalar_one()
        assert parent <= 0  # the parent never carries an estimate
        counts = await q.ops._big_counts(s)
        assert counts["audit_rows"] == 0  # small: exact count
        # the estimate query itself: pretend a partition holds many rows
        await s.execute(text(f"UPDATE pg_class SET reltuples = 250000 WHERE relname = '{parts}'"))
        q.ops._counts = None
        assert await q.ops._table_count(s, ops.AuditLog) == 250000
        await s.rollback()


async def test_partition_ddl_gives_up_on_a_lock_and_maintenance_goes_on(
    raw_engine, session_factory, make_qauth, clock, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """DB-323: a reader holding the table makes the DDL time out, not queue every audit insert."""
    _pg(raw_engine)
    from qauth.operations import audit_partitions as ap

    monkeypatch.setattr(ap, "LOCK_TIMEOUT", "300ms")
    q = make_qauth()
    clock.advance(days=400)  # months the migration did not make are due
    holder = session_factory()
    async with holder:
        await holder.execute(text("LOCK TABLE qauth_audit_log IN ACCESS SHARE MODE"))
        async with session_factory() as s:
            assert await asyncio.wait_for(q.audit_partitions.maintain(s), 10) == {}
        await holder.rollback()
    async with session_factory() as s:  # next run, nothing in the way
        result = await q.audit_partitions.maintain(s)
        assert result["audit_partitions_made"] >= 1


async def test_refresh_index_serves_the_used_history_sort(raw_engine, session_factory) -> None:  # type: ignore[no-untyped-def]
    """DB-324: the prune query reads (session_id, used_at) in order."""
    _pg(raw_engine)
    sid = uuid.uuid4()
    async with raw_engine.begin() as conn:
        await conn.execute(text("SET LOCAL session_replication_role = replica"))
        await conn.execute(
            text(
                "INSERT INTO qauth_refresh_tokens (id, session_id, token_hash, expires_at, used_at, replays) "
                "SELECT gen_random_uuid(), CASE WHEN g % 20 = 0 THEN :s ELSE gen_random_uuid() END, md5(g::text) || md5(g::text), "
                "now() + interval '1 day', now() - (g || ' seconds')::interval, 0 FROM generate_series(1, 60000) g"
            ),
            {"s": sid},
        )
        await conn.execute(text("ANALYZE qauth_refresh_tokens"))
        plan = "\n".join(
            r[0]
            for r in await conn.execute(
                text(
                    "EXPLAIN SELECT id FROM qauth_refresh_tokens WHERE session_id = :s AND used_at IS NOT NULL "
                    "ORDER BY used_at DESC, id DESC OFFSET 50"
                ),
                {"s": sid},
            )
        )
    assert "ix_qauth_refresh_session_used" in plan, plan
