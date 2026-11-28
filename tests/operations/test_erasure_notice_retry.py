# SPDX-License-Identifier: Apache-2.0
"""PRIV-303: an erasure notice a sink could not take is kept and retried, then given up."""

from sqlalchemy import func, select

from http_helpers import PW, Factory
from qauth.models import SinkErasureNotice
from qauth.operations import sinks as sinks_mod
from qauth.operations.sinks import MemorySink


async def _erase(q, s, email="ann@example.com"):  # type: ignore[no-untyped-def]
    user = await q.accounts.create_user(s, email=email, password=PW, must_change_password=False)
    await q.privacy.delete_user(s, user.id)
    return str(user.id)


async def _count(s) -> int:  # type: ignore[no-untyped-def]
    return (await s.execute(select(func.count()).select_from(SinkErasureNotice))).scalar_one()


async def test_a_down_sink_gets_the_notice_later(q, clock, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    sink = MemorySink()
    sink.fail = True
    q.sinks.add(sink)
    async with session_factory() as s:
        uid = await _erase(q, s)
        assert sink.received == [] and await _count(s) == 1
        assert await q.sinks.retry_erasure_notices(s) == 0  # not due yet
        clock.advance(seconds=120)
        assert await q.sinks.retry_erasure_notices(s) == 0 and await _count(s) == 1  # still down
        sink.fail = False
        clock.advance(seconds=3600)
        assert await q.sinks.retry_erasure_notices(s) == 1
        assert [e["target_id"] for e in sink.received if e["event"] == "privacy.erasure"] == [uid]
        assert await _count(s) == 0  # the raw id is gone from the queue


async def test_deliver_pass_drives_the_retry(q, clock, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    sink = MemorySink()
    sink.fail = True
    q.sinks.add(sink)
    async with session_factory() as s:
        await _erase(q, s)
        sink.fail = False
        clock.advance(seconds=61)
        await q.sinks.deliver(s)
        assert await _count(s) == 0
        assert any(e["event"] == "privacy.erasure" for e in sink.received)


async def test_a_notice_is_given_up_when_old(q, clock, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    sink = MemorySink()
    sink.fail = True
    q.sinks.add(sink)
    async with session_factory() as s:
        await _erase(q, s)
        clock.advance(seconds=sinks_mod.ERASURE_NOTICE_MAX_AGE.total_seconds() + 10)
        assert await q.sinks.retry_erasure_notices(s) == 0
        assert await _count(s) == 0 and sink.received == []


async def test_a_notice_for_a_removed_sink_is_dropped(q, clock, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    sink = MemorySink("gone")
    sink.fail = True
    q.sinks.add(sink)
    async with session_factory() as s:
        await _erase(q, s)
        q.sinks._sinks.clear()
        clock.advance(seconds=120)
        assert await q.sinks.retry_erasure_notices(s) == 0
        assert await _count(s) == 0
