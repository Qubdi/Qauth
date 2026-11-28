# SPDX-License-Identifier: Apache-2.0
import asyncio
import re
from datetime import timedelta
from typing import Self

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import RequestContext
from qauth.email import Mail, MemoryMailer, SmtpMailer
from qauth.errors import AuthError, InvalidCredentials, WeakPassword
from qauth.identity.recovery import LinkInvalid
from qauth.models import AuditLog, InstanceSetting, OutboxMessage, User

PW = "Correct-horse-battery-9"
NEW = "A-different-long-passphrase-2"
HOME = RequestContext(ip="198.51.100.1")
Factory = async_sessionmaker[AsyncSession]


@pytest.fixture
def mailer() -> MemoryMailer:
    return MemoryMailer()


@pytest.fixture
def q(make_qauth):  # type: ignore[no-untyped-def]
    """SRV-050: the email test needs a public_url, or its links would be relative."""
    return make_qauth(public_url="https://app.example.com")


@pytest.fixture
def qm(make_qauth, mailer):  # type: ignore[no-untyped-def]
    """A Qauth with email switched on (a test mailer stands in for SMTP)."""
    return make_qauth(mailer=mailer, public_url="https://app.example.com")


async def outbox(s: AsyncSession) -> list[OutboxMessage]:
    rows = await s.execute(
        select(OutboxMessage).order_by(OutboxMessage.created_at, OutboxMessage.id)
    )
    return list(rows.scalars())


def token_in(message: OutboxMessage) -> str:
    match = re.search(r"[?&](?:token|invite)=([\w-]+)", message.body)
    assert match, message.body
    return match.group(1)


async def person(q, s, email="ann@example.com", **kw):  # type: ignore[no-untyped-def]
    kw.setdefault("must_change_password", False)
    return await q.accounts.create_user(s, email=email, password=PW, **kw)


# ---- the SMTP server, settings and the outbox ----


class TinySmtp:
    """Just enough SMTP to receive messages in a test."""

    def __init__(self) -> None:
        self.messages: list[str] = []
        self.server: asyncio.Server | None = None

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"220 tiny ready\r\n")
        data_mode, buffer = False, []
        while line := await reader.readline():
            if data_mode:
                if line == b".\r\n":
                    self.messages.append("".join(buffer))
                    data_mode, buffer = False, []
                    writer.write(b"250 queued\r\n")
                else:
                    buffer.append(line.decode())
                continue
            command = line.decode().strip().upper()
            if command.startswith(("EHLO", "HELO")):
                writer.write(b"250 tiny\r\n")
            elif command.startswith("DATA"):
                data_mode = True
                writer.write(b"354 go\r\n")
            elif command.startswith("QUIT"):
                writer.write(b"221 bye\r\n")
                break
            else:
                writer.write(b"250 ok\r\n")
            await writer.drain()
        writer.close()

    async def __aenter__(self) -> Self:
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return self

    @property
    def port(self) -> int:
        assert self.server and self.server.sockets
        return int(self.server.sockets[0].getsockname()[1])

    async def __aexit__(self, *exc: object) -> None:
        assert self.server
        self.server.close()
        await self.server.wait_closed()


async def test_the_smtp_mailer_really_delivers() -> None:
    async with TinySmtp() as smtp:
        mailer = SmtpMailer("127.0.0.1", smtp.port, "noreply@example.com", security="none")
        await mailer.send(Mail("ann@example.com", "Hello", "Body text"))
    assert "Subject: Hello" in smtp.messages[0] and "Body text" in smtp.messages[0]
    assert "To: ann@example.com" in smtp.messages[0]


async def test_header_injection_is_impossible() -> None:
    async with TinySmtp() as smtp:
        mailer = SmtpMailer("127.0.0.1", smtp.port, "noreply@example.com", security="none")
        with pytest.raises(ValueError):
            await mailer.send(Mail("ann@example.com", "Hi\r\nBcc: evil@example.com", "x"))
    assert smtp.messages == []


async def test_email_stays_off_until_a_real_test_succeeds(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s, TinySmtp() as smtp:
        assert not await q.email.enabled(s)
        await q.email.configure(
            s,
            host="127.0.0.1",
            port=smtp.port,
            sender="noreply@example.com",
            password="s3cret",
            security="none",
            username="",
        )
        saved = await s.get(InstanceSetting, "smtp")
        assert saved.value["enabled"] is False and "s3cret" not in str(
            saved.value
        )  # encrypted at rest
        assert not await q.email.enabled(s)
        await q.email.send_test(s, "admin@example.com")
        assert await q.email.enabled(s)
        assert len(smtp.messages) == 1
        public = await q.email.public_settings(s)
        assert (
            public["password_set"] is True
            and "password_enc" not in public
            and "password" not in public
        )
        await q.email.disable(s)
        assert not await q.email.enabled(s)


async def test_a_failed_test_keeps_email_off(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await q.email.configure(
            s, host="127.0.0.1", port=1, sender="noreply@example.com", security="none"
        )
        with pytest.raises(AuthError) as err:
            await q.email.send_test(s, "admin@example.com")
        assert err.value.code == "smtp_test_failed" and err.value.status == 502
        assert not await q.email.enabled(s)


async def test_settings_are_validated(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        for kwargs in (
            {"host": "", "port": 25, "sender": "a@b.co"},
            {"host": "h", "port": 0, "sender": "a@b.co"},
            {"host": "h", "port": 25, "sender": "no-at-sign"},
            {"host": "h", "port": 25, "sender": "a@b.co\nBcc: x@y.z"},
            {"host": "h", "port": 25, "sender": "a@b.co", "security": "carrier-pigeon"},
        ):
            with pytest.raises(AuthError) as err:
                await q.email.configure(s, **kwargs)
            assert err.value.code == "invalid_smtp_settings"


async def test_the_outbox_sends_and_retries_without_ever_blocking_a_request(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, mailer, clock
) -> None:
    q = make_qauth(mailer=mailer, outbox_max_attempts=3)
    async with session_factory() as s:
        q.email.queue(s, "a@example.com", "One", "first")
        await s.commit()
        mailer.fail = True
        assert await q.email.process(s) == (0, 1)  # the outage did not raise
        (msg,) = await outbox(s)
        assert msg.status == "pending" and msg.attempts == 1 and "outage" in msg.last_error
        assert await q.email.process(s) == (0, 0)  # backing off: not due yet
        mailer.fail = False
        clock.advance(minutes=3)
        assert await q.email.process(s) == (1, 0)
        assert (await outbox(s))[0].status == "sent" and mailer.sent[0].subject == "One"

        q.email.queue(s, "b@example.com", "Two", "second")
        await s.commit()
        mailer.fail = True
        for _ in range(3):
            clock.advance(hours=2)
            await q.email.process(s)
        assert (await outbox(s))[1].status == "failed"  # gave up after max attempts
        assert await q.email.stats(s) == {"sent": 1, "failed": 1}


async def test_unconfigured_email_leaves_messages_queued(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        q.email.queue(s, "a@example.com", "Waiting", "x")
        await s.commit()
        assert await q.email.process(s) == (0, 0)
        assert (await outbox(s))[0].status == "pending"


async def test_old_sent_mail_is_purged(qm, session_factory: Factory, clock, mailer) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        qm.email.queue(s, "a@example.com", "Old", "x")
        await s.commit()
        await qm.email.process(s)
        clock.advance(days=31)
        assert await qm.email.purge(s) == 1


async def test_a_sent_message_keeps_no_body_and_a_stale_pending_one_expires(  # type: ignore[no-untyped-def]
    qm, q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        qm.email.queue(s, "a@example.com", "Sent", "link-1")
        await s.commit()
        await qm.email.process(s)
        assert (await outbox(s))[0].status == "sent" and (await outbox(s))[0].body == ""
        q.email.queue(s, "b@example.com", "Stuck", "link-2")  # no mailer: stays pending
        await s.commit()
        await q.email.purge(s)
        stuck = next(m for m in await outbox(s) if m.subject == "Stuck")
        assert stuck.status == "pending" and stuck.body == "link-2"
        clock.advance(days=3)
        await q.email.purge(s)
        stuck = next(m for m in await outbox(s) if m.subject == "Stuck")
        assert stuck.status == "failed" and stuck.body == ""


async def test_smtp_login_is_refused_without_encryption(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    with pytest.raises(ValueError):
        SmtpMailer(
            "127.0.0.1", 25, "a@example.com", username="u", password="p", security="none"
        )._send_blocking(Mail("x@example.com", "s", "b"))
    async with session_factory() as s:
        with pytest.raises(AuthError) as err:
            await q.email.configure(
                s,
                host="smtp.example.com",
                port=25,
                sender="a@example.com",
                username="u",
                password="p",
                security="none",
            )
        assert err.value.code == "invalid_smtp_settings"


# ---- verification ----


async def test_verification_email_flow(qm, session_factory: Factory, mailer, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await person(qm, s)
        (msg,) = await outbox(s)
        assert (
            msg.to_address == "ann@example.com"
            and "https://app.example.com/verify-email?token=" in msg.body
        )
        assert user.email_verified is False
        await qm.recovery.verify_email(s, token_in(msg), ctx=HOME)
        assert (await s.get(User, user.id)).email_verified is True
        with pytest.raises(LinkInvalid):  # single use
            await qm.recovery.verify_email(s, token_in(msg))
        stored = (await s.execute(select(OutboxMessage))).scalars().first()
        assert stored is not None
        row = (
            await s.execute(select(AuditLog).where(AuditLog.event == "email.verified"))
        ).scalar_one()
        assert row.actor_email == "ann@example.com"


async def test_verification_links_expire_and_resending_kills_older_ones(  # type: ignore[no-untyped-def]
    qm, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        user = await person(qm, s)
        first = token_in((await outbox(s))[0])
        assert await qm.recovery.send_verification(s, user)
        second = token_in((await outbox(s))[1])
        with pytest.raises(LinkInvalid):
            await qm.recovery.verify_email(s, first)  # replaced by the newer link
        clock.advance(hours=25)
        with pytest.raises(LinkInvalid):
            await qm.recovery.verify_email(s, second)  # expired
        with pytest.raises(LinkInvalid):
            await qm.recovery.verify_email(s, "not-a-token")


async def test_no_verification_mail_when_email_is_off_or_already_verified(  # type: ignore[no-untyped-def]
    q, qm, session_factory: Factory
) -> None:
    async with session_factory() as s:
        await person(q, s)  # no email set up
        assert await outbox(s) == []
        user = await person(qm, s, "bob@example.com")
        await qm.recovery.admin_mark_verified(s, user.id)
        assert await qm.recovery.send_verification(s, user) is False


async def test_login_can_require_a_verified_email(
    make_qauth, session_factory: Factory, mailer
) -> None:  # type: ignore[no-untyped-def]
    qm = make_qauth(mailer=mailer, require_verified_email=True)
    off = make_qauth(
        require_verified_email=True
    )  # email not (or no longer) set up: the gate stays on, except for instance admins
    async with session_factory() as s:
        await person(qm, s)
        await qm.accounts.create_user(
            s,
            email="x@example.com",
            password=PW,
            send_verification=False,
            must_change_password=False,
        )
        with pytest.raises(AuthError) as err:
            await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        assert (err.value.code, err.value.status) == ("email_not_verified", 403)
        with pytest.raises(InvalidCredentials):  # a wrong password never learns about verification
            await qm.sessions.login(
                s, email="ann@example.com", password="wrong wrong wrong", ctx=HOME
            )
        await qm.recovery.verify_email(s, token_in((await outbox(s))[0]))
        assert (
            await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        ).status == "ok"
        with pytest.raises(AuthError) as gate:  # fail closed: the gate is not silently dropped
            await off.sessions.login(s, email="x@example.com", password=PW, ctx=HOME)
        assert gate.value.code == "email_not_verified"
        await off.accounts.create_user(
            s,
            email="boss@example.com",
            password=PW,
            is_admin=True,
            send_verification=False,
            must_change_password=False,
        )
        assert (  # an instance admin still gets in, so nobody is locked out of the instance
            await off.sessions.login(s, email="boss@example.com", password=PW, ctx=HOME)
        ).status in ("ok", "mfa_required", "mfa_enrollment_required")


async def test_email_cannot_be_turned_off_while_verified_email_is_required(
    make_qauth, session_factory: Factory, mailer
) -> None:  # type: ignore[no-untyped-def]
    from qauth.errors import Conflict

    qm = make_qauth(mailer=mailer, require_verified_email=True)
    async with session_factory() as s:
        with pytest.raises(Conflict) as err:
            await qm.email.disable(s)
        assert err.value.code == "verified_email_required"
    free = make_qauth(mailer=mailer)
    async with session_factory() as s:
        await free.email.disable(s)  # nothing requires verification: allowed


# ---- forgotten password ----


async def test_forgot_password_sends_only_to_eligible_accounts(
    qm, session_factory: Factory, mailer
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        ann = await person(qm, s)
        off = await person(qm, s, "off@example.com")
        await qm.accounts.create_user(s, email="sso@example.com", password=None)
        await qm.accounts.disable_user(s, off.id)
        before = len(await outbox(s))
        for email in (
            "ann@example.com",
            "nobody@example.com",
            "off@example.com",
            "sso@example.com",
            "ANN@example.com ",
        ):
            assert (
                await qm.recovery.forgot_password(s, email, ctx=HOME) is None
            )  # same outcome for all
        mails = (await outbox(s))[before:]
        assert [m.to_address for m in mails] == [
            "ann@example.com"
        ] * 2  # ann asked twice (within the limit)
        assert "reset-password?token=" in mails[0].body and ann.id
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "password.reset_requested")))
            .scalars()
            .all()
        )
        assert len(rows) == 5 and "ann@example" not in str(
            [r.details for r in rows]
        )  # hashed identifier only


async def test_forgot_password_is_unavailable_without_email_and_is_rate_limited(  # type: ignore[no-untyped-def]
    q, make_qauth, session_factory: Factory, mailer
) -> None:
    async with session_factory() as s:
        with pytest.raises(AuthError) as err:
            await q.recovery.forgot_password(s, "ann@example.com")
        assert (err.value.code, err.value.status) == ("not_available", 404)
    qm = make_qauth(mailer=mailer, login_attempts=3)
    async with session_factory() as s:
        for i in range(3):
            await qm.recovery.forgot_password(s, f"u{i}@example.com", ctx=HOME)
        with pytest.raises(AuthError) as err:
            await qm.recovery.forgot_password(s, "u9@example.com", ctx=HOME)
        assert err.value.status == 429
        await qm.recovery.forgot_password(s, "u9@example.com", ctx=RequestContext(ip="192.0.2.9"))


async def test_a_stranger_cannot_use_up_the_owners_reset_quota(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        before = len(await outbox(s))
        stranger = RequestContext(ip="203.0.113.5")
        for _ in range(6):
            await qm.recovery.forgot_password(s, "ann@example.com", ctx=stranger)
        assert len(await outbox(s)) - before == 3  # one caller is held to three an hour
        await qm.recovery.forgot_password(
            s, "ann@example.com", ctx=RequestContext(ip="198.51.100.7")
        )
        assert len(await outbox(s)) - before == 4  # the owner still gets a link


async def test_an_address_has_a_ceiling_over_all_callers(qm, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        before = len(await outbox(s))
        for i in range(14):
            await qm.recovery.forgot_password(
                s, "ann@example.com", ctx=RequestContext(ip=f"203.0.113.{i}")
            )
        assert len(await outbox(s)) - before == 10  # nobody can flood an inbox


async def test_the_awaited_part_of_forgot_password_is_the_same_for_every_address(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """The route answers after `forgot_password_check`; the lookup, token and mail come later.
    The check must do identical work for a registered and an unknown address."""
    from sqlalchemy import event

    async with session_factory() as s:
        await person(qm, s)
        engine = s.sync_session.get_bind()
        statements: list[str] = []

        def record(conn, cursor, statement, *rest):  # type: ignore[no-untyped-def]
            statements.append(statement)

        async def no_lookup(*a, **k):  # type: ignore[no-untyped-def]
            raise AssertionError("the answer must not wait for an account lookup")

        qm.accounts.get_by_email = no_lookup  # type: ignore[method-assign]
        runs: list[list[str]] = []
        mails_before = len(await outbox(s))
        for email in ("ann@example.com", "nobody@example.com"):
            statements.clear()
            event.listen(engine, "before_cursor_execute", record)
            try:
                job = await qm.recovery.forgot_password_check(s, email, ctx=HOME)
            finally:
                event.remove(engine, "before_cursor_execute", record)
            runs.append(list(statements))
            assert job.allowed
        assert runs[0] == runs[1]  # the same statements, whoever asked
        assert not [x for x in runs[0] if "email_tokens" in x or "outbox" in x or "users" in x]
        assert len(await outbox(s)) == mails_before  # no mail and no token yet


async def test_reset_password_finishes_the_job(qm, session_factory: Factory, mailer) -> None:  # type: ignore[no-untyped-def]
    events = []
    qm.events.on("session.revoked", lambda **kw: events.append(kw["reason"]))
    async with session_factory() as s:
        user = await person(qm, s)
        login = await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await qm.sessions.authenticate(s, login.tokens.access_token)
        api, secret = await qm.api_tokens.create(
            s, principal, name="ci", scopes=["qauth.audit.read"]
        )
        await qm.recovery.forgot_password(s, "ann@example.com", ctx=HOME)
        link = token_in((await outbox(s))[-1])
        await qm.recovery.reset_password(s, link, NEW, ctx=HOME)

        with pytest.raises(AuthError):
            await qm.sessions.authenticate(s, login.tokens.access_token)  # every session ended
        with pytest.raises(AuthError):
            await qm.api_tokens.authenticate(s, secret, ctx=HOME)  # and every API token
        assert (
            await qm.sessions.login(s, email="ann@example.com", password=NEW, ctx=HOME)
        ).status == "ok"
        with pytest.raises(InvalidCredentials):
            await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        with pytest.raises(LinkInvalid):  # one use only
            await qm.recovery.reset_password(s, link, "Yet-another-long-passphrase-4!")
        assert "Your password was reset" in (await outbox(s))[-1].subject
        assert api.id and user.id and events == ["password_reset"]


async def test_a_weak_password_does_not_burn_the_reset_link(qm, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        await qm.recovery.forgot_password(s, "ann@example.com", ctx=HOME)
        link = token_in((await outbox(s))[-1])
        with pytest.raises(WeakPassword):
            await qm.recovery.reset_password(s, link, "short")
        with pytest.raises(AuthError) as err:
            await qm.recovery.reset_password(s, link, PW)  # the same password again
        assert err.value.code == "password_unchanged"
        await qm.recovery.reset_password(s, link, NEW)  # still valid


async def test_resetting_a_password_does_not_bypass_mfa(
    qm, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    import pyotp

    async with session_factory() as s:
        user = await person(qm, s)
        user.email_verified = True  # an unverified account would lose its factors instead
        await s.commit()
        login = await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await qm.sessions.authenticate(s, login.tokens.access_token)
        start = await qm.mfa.begin_enrollment(s, principal)
        await qm.mfa.confirm_enrollment(
            s, principal, pyotp.TOTP(start.secret).at(int(clock().timestamp()))
        )
        await qm.recovery.forgot_password(s, "ann@example.com", ctx=HOME)
        await qm.recovery.reset_password(s, token_in((await outbox(s))[-1]), NEW, ctx=HOME)
        again = await qm.sessions.login(s, email="ann@example.com", password=NEW, ctx=HOME)
        assert again.status == "mfa_required" and again.tokens is None


async def test_reset_links_expire_and_older_ones_die(qm, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        await qm.recovery.forgot_password(s, "ann@example.com", ctx=RequestContext(ip="1.1.1.1"))
        old = token_in((await outbox(s))[-1])
        await qm.recovery.forgot_password(s, "ann@example.com", ctx=RequestContext(ip="2.2.2.2"))
        new = token_in((await outbox(s))[-1])
        with pytest.raises(LinkInvalid):
            await qm.recovery.reset_password(s, old, NEW)
        clock.advance(minutes=61)
        with pytest.raises(LinkInvalid):
            await qm.recovery.reset_password(s, new, NEW)


async def test_admin_reset_link_works_without_email(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await person(q, s)
        link = await q.recovery.admin_reset_link(s, user.id)
        assert link.startswith("?token=") or "reset-password?token=" in link
        await q.recovery.reset_password(s, link.split("token=")[1], NEW)
        assert (
            await q.sessions.login(s, email="ann@example.com", password=NEW, ctx=HOME)
        ).status == "ok"
        events = [r.event for r in (await s.execute(select(AuditLog))).scalars()]
        assert "password.reset_link_issued" in events


# ---- changing the address ----


async def test_guessing_the_password_at_email_change_is_throttled(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(login_attempts=3, mailer=MemoryMailer())
    async with session_factory() as s:
        user = await person(q, s)
        await q.recovery.admin_mark_verified(s, user.id)
        login = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        for _ in range(3):
            with pytest.raises(InvalidCredentials):
                await q.recovery.request_email_change(
                    s, principal, new_email="new@example.com", password="wrong wrong wrong"
                )
        with pytest.raises(InvalidCredentials):  # locked: even the right password is refused
            await q.recovery.request_email_change(
                s, principal, new_email="new@example.com", password=PW
            )


async def test_email_change_needs_the_new_address_to_confirm(qm, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await person(qm, s)
        await qm.recovery.admin_mark_verified(s, user.id)
        login = await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await qm.sessions.authenticate(s, login.tokens.access_token)
        with pytest.raises(InvalidCredentials):
            await qm.recovery.request_email_change(
                s, principal, new_email="new@example.com", password="wrong wrong wrong"
            )
        await qm.recovery.request_email_change(
            s, principal, new_email="New@Example.com", password=PW
        )
        mails = await outbox(s)
        to_new = next(m for m in mails if m.to_address == "new@example.com")
        assert any(
            m.to_address == "ann@example.com" and "email change" in m.subject for m in mails
        )  # old address told
        assert (await s.get(User, user.id)).email == "ann@example.com"  # nothing changed yet
        await qm.recovery.forgot_password(s, "ann@example.com", ctx=HOME)
        old_reset = token_in(
            [
                m
                for m in await outbox(s)
                if "eset" in m.subject and m.to_address == "ann@example.com"
            ][-1]
        )
        await qm.recovery.confirm_email_change(s, token_in(to_new), ctx=HOME)
        with pytest.raises(LinkInvalid):  # a reset link sent to the old address is retired too
            await qm.recovery.reset_password(s, old_reset, "Another-long-passphrase-1!")
        changed = await s.get(User, user.id)
        assert changed.email == "new@example.com" and changed.email_verified
        assert any(
            m.to_address == "ann@example.com" and "was changed" in m.subject
            for m in await outbox(s)
        )
        assert (
            await qm.sessions.login(s, email="new@example.com", password=PW, ctx=HOME)
        ).status == "ok"
        with pytest.raises(LinkInvalid):
            await qm.recovery.confirm_email_change(s, token_in(to_new))


async def test_email_change_rejects_taken_addresses_and_needs_email(
    q, qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        await person(qm, s, "bob@example.com")
        login = await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await qm.sessions.authenticate(s, login.tokens.access_token)
        # the answer is the same as for a free address; the owner is told instead of the asker
        await qm.recovery.request_email_change(
            s, principal, new_email="bob@example.com", password=PW
        )
        to_bob = [m for m in await outbox(s) if "tried to use your email" in m.subject]
        assert len(to_bob) == 1 and to_bob[0].to_address == "bob@example.com"
        assert "token=" not in to_bob[0].body
        with pytest.raises(AuthError) as err:
            await q.recovery.request_email_change(
                s, principal, new_email="x@example.com", password=PW
            )
        assert err.value.code == "not_available"


# ---- invitations by email ----


async def test_an_emailed_invitation_counts_as_verified(qm, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, token = await qm.invitations.create(
            s, email="new@example.com", role="member", send_email=True
        )
        (msg,) = await outbox(s)
        assert msg.to_address == "new@example.com" and f"invite={token}" in msg.body
        user = await qm.accounts.register(s, token=token, email="new@example.com", password=PW)
        assert user.email_verified is True
        assert len(await outbox(s)) == 1  # no verification mail: the address already proved itself


async def test_a_copied_invitation_link_does_not_verify_the_address(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, token = await qm.invitations.create(
            s, email="new@example.com"
        )  # not emailed by the system
        user = await qm.accounts.register(s, token=token, email="new@example.com", password=PW)
        assert user.email_verified is False
        assert any("Verify your email" in m.subject for m in await outbox(s))


# ---- alerts ----


async def test_security_alerts(qm, make_qauth, session_factory: Factory, mailer) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:

        async def subjects() -> list[str]:
            return [m.subject for m in await outbox(s)]

        user = await person(qm, s)
        await qm.recovery.admin_mark_verified(s, user.id)
        await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        assert not any(
            "New sign-in" in x for x in await subjects()
        )  # the first address is not news
        other = RequestContext(ip="203.0.113.77")
        login = await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=other)
        assert any("New sign-in" in x for x in await subjects())
        principal = await qm.sessions.authenticate(s, login.tokens.access_token)
        await qm.credentials.change_password(s, principal, current_password=PW, new_password=NEW)
        assert any("password was changed" in x for x in await subjects())

    quiet = make_qauth(mailer=mailer, send_alerts=False)
    async with session_factory() as s:
        before = len(await outbox(s))
        await quiet.accounts.create_user(
            s,
            email="q@example.com",
            password=PW,
            must_change_password=False,
            send_verification=False,
        )
        login = await quiet.sessions.login(s, email="q@example.com", password=PW, ctx=HOME)
        principal = await quiet.sessions.authenticate(s, login.tokens.access_token)
        await quiet.credentials.change_password(s, principal, current_password=PW, new_password=NEW)
        assert len(await outbox(s)) == before  # alerts switched off: nothing queued


# ---- password history and expiry (N16) ----


async def test_password_history_blocks_reuse(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(password_history=2)
    async with session_factory() as s:
        await person(q, s)
        login = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        p2, p3, p4 = (
            "Second-long-passphrase-1!",
            "Third-long-passphrase-2!",
            "Fourth-long-passphrase-3!",
        )
        await q.credentials.change_password(s, principal, current_password=PW, new_password=p2)
        await q.credentials.change_password(s, principal, current_password=p2, new_password=p3)
        with pytest.raises(WeakPassword) as err:
            await q.credentials.change_password(s, principal, current_password=p3, new_password=PW)
        assert err.value.rules == ["recently_used"]
        await q.credentials.change_password(s, principal, current_password=p3, new_password=p4)
        await q.credentials.change_password(
            s, principal, current_password=p4, new_password=PW
        )  # PW aged out of the last 2


async def test_password_history_keeps_only_the_configured_number(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    from sqlalchemy import func, select

    from qauth.models import PasswordHistory

    q = make_qauth(password_history=2)
    async with session_factory() as s:
        await person(q, s)
        login = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        old = PW
        for new in (
            "Second-long-passphrase-1!",
            "Third-long-passphrase-2!",
            "Fourth-long-passphrase-3!",
        ):
            clock.advance(minutes=1)
            await q.credentials.change_password(
                s, principal, current_password=old, new_password=new
            )
            old = new
        kept = (await s.execute(select(func.count()).select_from(PasswordHistory))).scalar_one()
        assert kept == 2


async def test_passwords_can_expire(make_qauth, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(password_max_age_days=90)
    async with session_factory() as s:
        await person(q, s)
        assert not (
            await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        ).must_change_password
        clock.advance(days=91)
        late = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        assert late.must_change_password  # the same session is restricted until it is changed
        principal = await q.sessions.authenticate(s, late.tokens.access_token)
        assert principal.must_change_password
        await q.credentials.change_password(s, principal, current_password=PW, new_password=NEW)
        assert not (
            await q.sessions.login(s, email="ann@example.com", password=NEW, ctx=HOME)
        ).must_change_password
        assert timedelta(days=90).days == 90


async def test_a_reset_on_an_unverified_account_drops_factors_set_before_the_owner_came(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        user = await person(q, s)
        user.email_verified, user.mfa_enabled, user.mfa_secret_enc = False, True, "x"
        await s.commit()
        link = await q.recovery.admin_reset_link(s, user.id)
        await q.recovery.reset_password(s, link.split("token=")[1], NEW)
        await s.refresh(user)
        assert user.mfa_enabled is False and user.mfa_secret_enc is None and user.email_verified

        user.mfa_enabled, user.mfa_secret_enc = True, "y"  # now it is the owner's: kept
        await s.commit()
        link = await q.recovery.admin_reset_link(s, user.id)
        await q.recovery.reset_password(
            s, link.split("token=")[1], "Yet-another-long-passphrase-4!"
        )
        await s.refresh(user)
        assert user.mfa_enabled is True


async def test_a_stored_smtp_password_does_not_follow_a_new_host_or_login(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    base = {"port": 587, "sender": "noreply@example.com", "security": "starttls"}
    async with session_factory() as s:
        await q.email.configure(
            s, host="smtp.a.example.com", username="u", password="pw-one", **base
        )
        await q.email.configure(s, host="smtp.a.example.com", username="u", **base)  # same place
        assert (await q.email.public_settings(s))["password_set"] is True
        await q.email.configure(s, host="smtp.evil.example.com", username="u", **base)
        assert (await q.email.public_settings(s))["password_set"] is False
        await q.email.configure(s, host="smtp.a.example.com", username="u", password="pw", **base)
        await q.email.configure(s, host="smtp.a.example.com", username="other", **base)
        assert (await q.email.public_settings(s))["password_set"] is False


def test_smtp_connects_to_the_address_it_resolved_and_keeps_the_name(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import socket

    answers = iter([[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 25))]])
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: next(answers)
    )  # a second call would fail
    mailer = SmtpMailer("mail.example.com", 25, "noreply@example.com")
    dialed: list[tuple[str, int]] = []

    class Fake:
        def __init__(self, **kw) -> None:  # type: ignore[no-untyped-def]
            pass

        def connect(self, host, port):  # type: ignore[no-untyped-def]
            dialed.append((host, port))
            assert self._host == "mail.example.com"  # the name stays, for the TLS check

    monkeypatch.setattr("qauth.email.smtplib.SMTP", Fake)
    mailer._connect(None)  # type: ignore[arg-type]
    assert dialed == [("192.0.2.10", 25)]


async def test_a_projects_smtp_server_must_be_public_on_a_mail_port(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    from qauth.email import project_key

    key = project_key("proj-1")
    base = {"sender": "noreply@example.com", "key": key}
    async with session_factory() as s:
        for host, port in (
            ("127.0.0.1", 587),
            ("localhost", 587),
            ("10.0.0.5", 25),
            ("smtp.example.com", 6379),  # a mail host on a port that is not a mail port
            ("smtp.example.com", 22),
        ):
            with pytest.raises(AuthError) as err:
                await q.email.configure(s, host=host, port=port, **base)
            assert err.value.code == "invalid_smtp_settings"
        await q.email.configure(s, host="smtp.example.com", port=587, **base)
        # the instance's own server is the operator's choice: any port, private network allowed
        await q.email.configure(s, host="127.0.0.1", port=1025, sender="a@example.com")


async def test_a_projects_smtp_test_does_not_reach_private_addresses_or_echo_errors(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    from qauth.email import project_key

    key = project_key("proj-1")
    async with session_factory() as s, TinySmtp() as smtp:
        # saved while the name looked public, then the name moved inside (DNS rebinding)
        s.add(
            InstanceSetting(
                key=key,
                value={
                    "host": "127.0.0.1",
                    "port": smtp.port,
                    "sender": "a@example.com",
                    "username": "",
                    "password_enc": "",
                    "security": "none",
                    "enabled": False,
                    "tested_at": None,
                },
            )
        )
        await s.commit()
        with pytest.raises(AuthError) as err:
            await q.email.send_test(s, "ann@example.com", key=key)
        assert err.value.code == "smtp_test_failed" and err.value.extra["reason"] == "OSError"
    assert smtp.messages == []


async def test_email_change_follows_the_sign_up_domain_list(qm, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    from qauth.errors import Forbidden

    async with session_factory() as s:
        await person(qm, s)
        await qm.signup.update(s, mode="open", domains=["example.com"])
        login = await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await qm.sessions.authenticate(s, login.tokens.access_token)
        with pytest.raises(Forbidden):
            await qm.recovery.request_email_change(
                s, principal, new_email="ann@elsewhere.org", password=PW
            )
        await qm.recovery.request_email_change(
            s, principal, new_email="ann2@example.com", password=PW
        )


async def test_changing_the_password_kills_an_earlier_reset_link(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        await qm.recovery.forgot_password(s, "ann@example.com", ctx=HOME)
        link = token_in((await outbox(s))[-1])
        login = await qm.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await qm.sessions.authenticate(s, login.tokens.access_token)
        await qm.credentials.change_password(s, principal, current_password=PW, new_password=NEW)
        with pytest.raises(LinkInvalid):
            await qm.recovery.reset_password(s, link, "Yet-another-long-passphrase-4!")


async def test_email_cannot_be_turned_on_without_a_public_url(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SRV-050: with no public_url every link in a mail is relative, so the test send refuses."""
    q = make_qauth()
    async with session_factory() as s:
        await q.email.configure(
            s, host="127.0.0.1", port=1, sender="noreply@example.com", security="none"
        )
        with pytest.raises(AuthError) as err:
            await q.email.send_test(s, "admin@example.com")
        assert err.value.code == "public_url_required" and err.value.status == 409
        assert not await q.email.enabled(s)
