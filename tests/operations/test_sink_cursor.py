# SPDX-License-Identifier: Apache-2.0
"""Audit sinks: the cursor waits for young events and never skips a late commit."""


from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.operations.sinks import MemorySink

PW = "Correct-horse-battery-9"
Factory = async_sessionmaker[AsyncSession]


# ---- SRV-015: sinks and late commits ----


async def test_the_sink_cursor_waits_for_young_events(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    q = make_qauth(sink_commit_lag_seconds=10)
    sink = MemorySink()
    q.sinks.add(sink)
    async with session_factory() as s:
        q.audit.write(s, "doc.edit", target_id="old")
        await s.commit()
        clock.advance(seconds=30)
        q.audit.write(s, "doc.edit", target_id="young")
        await s.commit()
        assert (await q.sinks.deliver(s))["memory"].delivered == 1  # only the settled one
        clock.advance(seconds=11)
        assert (await q.sinks.deliver(s))["memory"].delivered == 1
        assert [e["target_id"] for e in sink.received] == ["old", "young"]


async def test_a_late_committed_older_id_is_not_skipped(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    q = make_qauth(sink_commit_lag_seconds=10)
    sink = MemorySink()
    q.sinks.add(sink)
    async with session_factory() as slow, session_factory() as fast:
        q.audit.write(slow, "doc.edit", target_id="slow")  # lower id, committed last
        await slow.flush()
        q.audit.write(fast, "doc.edit", target_id="fast")
        await fast.commit()
        async with session_factory() as reader:
            assert (await q.sinks.deliver(reader))["memory"].delivered == 0  # too young yet
            await slow.commit()
            clock.advance(seconds=11)
            await q.sinks.deliver(reader)
        assert [e["target_id"] for e in sink.received] == ["slow", "fast"]


