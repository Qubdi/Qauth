# SPDX-License-Identifier: Apache-2.0
"""The outbox: messages are claimed, released and retried safely."""

import asyncio
from datetime import timedelta

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.email import Mail, MemoryMailer
from qauth.errors import AuthError
from qauth.models import (
    OutboxMessage,
)

PW = "Correct-horse-battery-9"
Factory = async_sessionmaker[AsyncSession]


# ---- SRV-013 / SRV-014: the outbox ----


async def test_messages_without_a_mailer_do_not_block_the_ones_behind_them(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    mailer = MemoryMailer()
    q = make_qauth(mailer=mailer)
    async with session_factory() as s:
        # three older messages for a project that has no usable mailer fill a batch of three
        for i in range(3):
            q.email.queue(s, f"x{i}@example.com", f"Stuck {i}", "x", project="ghost")
            clock.advance(seconds=1)
        q.email.queue(s, "ok@example.com", "Fine", "x")
        await s.commit()
        real = q.email._mailer

        def picky(data, *, own=False):  # type: ignore[no-untyped-def]
            if own:
                raise AuthError("not_available", status=404)
            return real(data, own=own)

        async def mode(session, project):  # type: ignore[no-untyped-def]
            return "own" if project == "ghost" else "inherit"

        q.email._mailer = picky  # type: ignore[method-assign]
        q.projects.email_mode = mode  # type: ignore[method-assign]
        assert await q.email.process(s, limit=3) == (0, 0)  # the three stuck ones are looked at
        assert await q.email.process(s, limit=3) == (1, 0)  # and the good one is reached next
        assert [m.subject for m in mailer.sent] == ["Fine"]
        stuck = (
            (await s.execute(select(OutboxMessage).where(OutboxMessage.status == "pending")))
            .scalars()
            .all()
        )
        assert len(stuck) == 3 and all(m.next_attempt_at > clock() for m in stuck)


class SlowMailer(MemoryMailer):
    """Writes to the message's row from another session while it is being sent."""

    def __init__(self, factory: Factory) -> None:
        super().__init__()
        self.factory = factory
        self.seen: list[tuple[str, str]] = []

    async def send(self, mail: Mail) -> None:
        async with self.factory() as other:
            row = (
                await other.execute(
                    select(OutboxMessage).where(OutboxMessage.to_address == mail.to)
                )
            ).scalar_one()
            self.seen.append((row.status, mail.to))
            # a held row lock would make this wait (and the test time out)
            await other.execute(
                text("UPDATE qauth_outbox SET last_error = 'touched' WHERE to_address = :t"),
                {"t": mail.to},
            )
            await other.commit()
        await super().send(mail)


async def test_a_message_is_claimed_and_released_before_the_mailer_runs(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    mailer = SlowMailer(session_factory)
    q = make_qauth(mailer=mailer)
    async with session_factory() as s:
        q.email.queue(s, "a@example.com", "One", "x")
        await s.commit()
        assert await asyncio.wait_for(q.email.process(s), 10) == (1, 0)
        assert mailer.seen == [("sending", "a@example.com")]
        row = (await s.execute(select(OutboxMessage))).scalar_one()
        assert row.status == "sent" and row.body == ""


async def test_a_message_left_sending_by_a_crash_is_queued_again(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    mailer = MemoryMailer()
    q = make_qauth(mailer=mailer, outbox_send_timeout=60)
    async with session_factory() as s:
        q.email.queue(s, "a@example.com", "One", "x")
        await s.commit()
        row = (await s.execute(select(OutboxMessage))).scalar_one()
        row.status, row.next_attempt_at = "sending", clock() + timedelta(seconds=60)
        await s.commit()
        assert await q.email.process(s) == (0, 0)  # still within its time
        clock.advance(seconds=61)
        assert await q.email.process(s) == (1, 0)
        assert len(mailer.sent) == 1




async def test_mail_for_a_pool_follows_the_apps_email_choice(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    """SRV-041: a reset or alert for a person of an app's pool is not sent by the instance mailer
    when the app turned email off."""
    import uuid

    mailer = MemoryMailer()
    q = make_qauth(mailer=mailer)
    pool = uuid.uuid4()

    async def any_client(session, realm_id):  # type: ignore[no-untyped-def]
        return "shop" if realm_id == pool else None

    async def mode(session, project):  # type: ignore[no-untyped-def]
        return "off" if project == "shop" else "inherit"

    q.realms.any_client = any_client  # type: ignore[method-assign]
    q.projects.email_mode = mode  # type: ignore[method-assign]
    async with session_factory() as s:
        q.email.queue(s, "pool@example.com", "Reset", "x", realm_id=pool)  # no project named
        q.email.queue(s, "own@example.com", "Hello", "x")
        await s.commit()
        assert await q.email.process(s) == (1, 1)
    assert [m.subject for m in mailer.sent] == ["Hello"]


async def test_a_reset_mail_goes_before_older_ordinary_mail(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    """SRV-301: priority mail is sent first, whatever its age."""
    mailer = MemoryMailer()
    q = make_qauth(mailer=mailer)
    async with session_factory() as s:
        for i in range(3):
            q.email.queue(s, f"bulk{i}@example.com", f"Bulk {i}", "x")
            clock.advance(seconds=1)
        q.email.queue(s, "ann@example.com", "Reset", "x", priority=1)
        await s.commit()
        await q.email.process(s, limit=1)
    assert [m.subject for m in mailer.sent] == ["Reset"]
