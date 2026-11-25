# SPDX-License-Identifier: Apache-2.0
"""Medium audit findings in the database, outbox and sink layers (DB-001 to DB-022, SRV-013 to SRV-015)."""

import asyncio
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import func, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from qauth.email import Mail, MemoryMailer
from qauth.errors import AuthError
from qauth.migrations import downgrade, migrate, upgrade
from qauth.models import (
    ApiToken,
    AuthSession,
    EmailToken,
    Invitation,
    OutboxMessage,
    ScimToken,
    SigningKey,
)
from qauth.operations.maintenance import run_maintenance
from qauth.operations.sinks import MemorySink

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
    assert [r[0] for r in rows] == [ScriptDirectory.from_config(cfg).get_current_head()]  # one row, the newest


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
        await conn.run_sync(downgrade, "0002")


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


# ---- DB-003 / DB-004: maintenance ----


async def test_maintenance_removes_what_has_been_dead_for_a_while(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    q = make_qauth(expired_retention_days=30, idle_timeout=86400)
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        now = clock()
        long_ago, recent = now - timedelta(days=40), now - timedelta(days=5)
        soon = now + timedelta(days=9)

        def sess(seen=now, **kw):  # type: ignore[no-untyped-def]
            return AuthSession(
                id=uuid.uuid4(), user_id=user.id, sv=0, created_at=long_ago, last_seen_at=seen, **kw
            )

        s.add_all(
            [
                sess(revoked_at=long_ago),  # gone
                sess(revoked_at=recent),  # kept for support
                sess(expires_at=long_ago),  # gone
                sess(seen=now - timedelta(days=40)),  # idle for ages: gone
                sess(),  # live
                EmailToken(user_id=user.id, purpose="reset_password", token_hash="h1",
                           expires_at=long_ago, created_at=long_ago),
                EmailToken(user_id=user.id, purpose="reset_password", token_hash="h2",
                           expires_at=soon, created_at=now),
                EmailToken(user_id=user.id, purpose="verify_email", token_hash="h3",
                           expires_at=soon, used_at=long_ago, created_at=long_ago),
                ApiToken(user_id=user.id, name="old", prefix="qa1", token_hash="t1",
                         expires_at=long_ago, created_at=long_ago),
                ApiToken(user_id=user.id, name="revoked", prefix="qa2", token_hash="t2",
                         revoked_at=long_ago, created_at=long_ago),
                ApiToken(user_id=user.id, name="live", prefix="qa3", token_hash="t3",
                         expires_at=soon, created_at=now),
                Invitation(token_hash="i1", expires_at=long_ago, created_at=long_ago),
                Invitation(token_hash="i2", revoked_at=long_ago, expires_at=soon,
                           created_at=long_ago),
                Invitation(token_hash="i3", expires_at=soon, created_at=now),
                ScimToken(realm_id=uuid.uuid4(), name="old", token_hash="s1",
                          revoked_at=long_ago, created_at=long_ago),
                ScimToken(realm_id=uuid.uuid4(), name="live", token_hash="s2", created_at=now),
            ]
        )  # fmt: skip
        await s.commit()

        removed = await run_maintenance(q, s)
        assert removed["dead_sessions"] == 3
        assert removed["spent_email_tokens"] == 2
        assert removed["dead_api_tokens"] == 2
        assert removed["old_invitations"] == 2
        assert removed["revoked_scim_tokens"] == 1

        async def count(model):  # type: ignore[no-untyped-def]
            return (await s.execute(select(func.count()).select_from(model))).scalar_one()

        assert await count(AuthSession) == 2  # the recently revoked one and the live one
        assert await count(EmailToken) == 1
        assert await count(ApiToken) == 1
        assert await count(Invitation) == 1
        assert await count(ScimToken) == 1
