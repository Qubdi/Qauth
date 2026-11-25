# SPDX-License-Identifier: Apache-2.0
import asyncio

import pyotp
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.audit import Actor
from qauth.config import RequestContext
from qauth.errors import AuthError, Conflict, InvalidCredentials, InvalidToken
from qauth.models import AuditLog, AuthSession, KnownAddress, RecoveryCode, User

PW = "Correct-horse-battery-9"
NEW = "A-different-long-passphrase-2"
EMAIL = "ann@example.com"
HOME = RequestContext(ip="198.51.100.1")
Factory = async_sessionmaker[AsyncSession]


def code_at(secret: str, clock, offset: int = 0) -> str:  # type: ignore[no-untyped-def]
    return pyotp.TOTP(secret).at(int(clock().timestamp()) + offset * 30)

async def unused_codes(s: AsyncSession, user_id) -> int:  # type: ignore[no-untyped-def]
    """Recovery codes still unspent (what the person has left, read from the table)."""
    return (
        await s.execute(
            select(func.count())
            .select_from(RecoveryCode)
            .where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None))
        )
    ).scalar_one()


async def make_user(q, s, email=EMAIL, **kw):  # type: ignore[no-untyped-def]
    return await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, **kw
    )


async def principal_for(q, s, email=EMAIL):  # type: ignore[no-untyped-def]
    result = await q.sessions.login(s, email=email, password=PW, ctx=HOME)
    return await q.sessions.authenticate(s, result.tokens.access_token), result.tokens


async def enroll(q, s, clock, email=EMAIL):  # type: ignore[no-untyped-def]
    """Create a user with MFA on. Returns (principal, tokens, secret, recovery_codes)."""
    principal, tokens = await principal_for(q, s, email)
    start = await q.mfa.begin_enrollment(s, principal)
    codes = await q.mfa.confirm_enrollment(s, principal, code_at(start.secret, clock), ctx=HOME)
    clock.advance(seconds=30)  # the next step, so login codes are not the enrollment code
    return principal, tokens, start.secret, codes


async def login_with_mfa(q, s, secret, clock, ctx=HOME, offset=0):  # type: ignore[no-untyped-def]
    first = await q.sessions.login(s, email=EMAIL, password=PW, ctx=ctx)
    assert first.status == "mfa_required"
    return await q.mfa.complete_login(
        s, ticket=first.mfa_ticket, code=code_at(secret, clock, offset), ctx=ctx
    )


# ---- enrollment ----


async def test_enrollment_flow(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await make_user(q, s)
        principal, _ = await principal_for(q, s)
        start = await q.mfa.begin_enrollment(s, principal)
        assert start.uri.startswith("otpauth://totp/") and "ann%40example.com" in start.uri
        assert "issuer=Qauth" in start.uri and start.secret in start.uri
        row = await s.get(User, user.id)
        assert (
            not row.mfa_enabled and row.mfa_pending_enc and start.secret not in row.mfa_pending_enc
        )
        with pytest.raises(AuthError) as err:
            await q.mfa.confirm_enrollment(s, principal, "000000")
        assert err.value.code == "invalid_code"
        assert not (await s.get(User, user.id)).mfa_enabled  # a wrong code does not enable it

        codes = await q.mfa.confirm_enrollment(s, principal, code_at(start.secret, clock))
        row = await s.get(User, user.id)
        assert row.mfa_enabled and row.mfa_secret_enc and row.mfa_pending_enc is None
        assert start.secret not in row.mfa_secret_enc  # encrypted at rest
        assert len(codes) == 10 and len(set(codes)) == 10
        assert all(len(c) == 23 and c.count("-") == 3 for c in codes)  # 80 bits
        stored = (await s.execute(select(RecoveryCode.code_hash))).scalars().all()
        assert len(stored) == 10 and not set(codes) & set(stored)  # only hashes are stored
        assert await unused_codes(s, user.id) == 10
        # keyed, not plain SHA-256 of the code (SEC-013)
        from qauth.tokens import hash_token

        assert hash_token(codes[0].replace("-", "")) not in stored
        assert q.mfa._hash_recovery(codes[0]) in stored


async def test_enrollment_edge_cases(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await make_user(q, s)
        principal, _ = await principal_for(q, s)
        with pytest.raises(AuthError) as err:
            await q.mfa.confirm_enrollment(s, principal, "123456")
        assert err.value.code == "mfa_not_started"
        first = await q.mfa.begin_enrollment(s, principal)
        second = await q.mfa.begin_enrollment(s, principal)  # starting again replaces the secret
        assert first.secret != second.secret
        with pytest.raises(AuthError):
            await q.mfa.confirm_enrollment(s, principal, code_at(first.secret, clock))
        await q.mfa.confirm_enrollment(s, principal, code_at(second.secret, clock))
        with pytest.raises(Conflict):
            await q.mfa.begin_enrollment(s, principal)


# ---- login with MFA ----


async def test_password_alone_creates_no_session_when_mfa_is_on(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await make_user(q, s)
        await enroll(q, s, clock)
        before = (await s.execute(select(func.count()).select_from(AuthSession))).scalar_one()
        result = await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        assert result.status == "mfa_required" and result.tokens is None and result.mfa_ticket
        after = (await s.execute(select(func.count()).select_from(AuthSession))).scalar_one()
        assert after == before  # no session until the code is verified


async def test_an_address_is_trusted_only_after_the_second_step(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await make_user(q, s)
        _, _, secret, _ = await enroll(q, s, clock)
        stranger = RequestContext(ip="203.0.113.77")
        first = await q.sessions.login(s, email=EMAIL, password=PW, ctx=stranger)
        assert first.status == "mfa_required"  # the password alone, from a new address
        count = (await s.execute(select(func.count()).select_from(KnownAddress))).scalar_one()
        await login_with_mfa(q, s, secret, clock, ctx=stranger)
        after = (await s.execute(select(func.count()).select_from(KnownAddress))).scalar_one()
        assert after == count + 1  # remembered once the code was accepted


async def test_login_completes_with_a_code_and_the_ticket_works_once(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await make_user(q, s)
        _, _, secret, _ = await enroll(q, s, clock)
        first = await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        result = await q.mfa.complete_login(
            s, ticket=first.mfa_ticket, code=code_at(secret, clock), ctx=HOME
        )
        assert result.status == "ok"
        assert (await q.sessions.authenticate(s, result.tokens.access_token)).mfa_enabled
        clock.advance(seconds=30)
        with pytest.raises(InvalidToken):  # the same ticket cannot start a second session
            await q.mfa.complete_login(s, ticket=first.mfa_ticket, code=code_at(secret, clock))
        audit = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "auth.sign_in")))
            .scalars()
            .all()
        )
        assert audit[-1].details == {"method": "password+totp"}


async def test_a_ticket_is_not_an_access_token_and_expires(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await make_user(q, s)
        _, tokens, secret, _ = await enroll(q, s, clock)
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, ticket)
        with pytest.raises(InvalidToken):  # and an access token is not a ticket
            await q.mfa.complete_login(s, ticket=tokens.access_token, code="000000")
        clock.advance(seconds=301)
        with pytest.raises(InvalidToken) as err:
            await q.mfa.complete_login(s, ticket=ticket, code=code_at(secret, clock))
        assert err.value.code == "token_expired"


async def test_totp_codes_cannot_be_replayed_or_go_backwards(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await make_user(q, s)
        _, _, secret, _ = await enroll(q, s, clock)
        used = code_at(secret, clock)
        t1 = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        await q.mfa.complete_login(s, ticket=t1, code=used, ctx=HOME)
        t2 = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        with pytest.raises(InvalidCredentials):  # same code, same 30 s step
            await q.mfa.complete_login(s, ticket=t2, code=used, ctx=HOME)
        clock.advance(seconds=30)
        older = code_at(secret, clock, offset=-2)  # outside the drift window
        with pytest.raises(InvalidCredentials):
            await q.mfa.complete_login(s, ticket=t2, code=older, ctx=HOME)
        await q.mfa.complete_login(s, ticket=t2, code=code_at(secret, clock), ctx=HOME)


async def test_one_step_of_clock_drift_is_tolerated(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await make_user(q, s)
        _, _, secret, _ = await enroll(q, s, clock)
        result = await login_with_mfa(q, s, secret, clock, offset=1)  # phone is 30 s ahead
        assert result.status == "ok"


async def test_wrong_codes_lock_mfa_separately(make_qauth, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(mfa_attempts=3, lockout_seconds=600)
    async with session_factory() as s:
        await make_user(q, s)
        _, _, secret, _ = await enroll(q, s, clock)
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        for _ in range(3):
            with pytest.raises(InvalidCredentials):
                await q.mfa.complete_login(s, ticket=ticket, code="000000", ctx=HOME)
        with pytest.raises(InvalidCredentials):  # locked: the right code is refused too
            await q.mfa.complete_login(s, ticket=ticket, code=code_at(secret, clock), ctx=HOME)
        clock.advance(seconds=601)
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        await q.mfa.complete_login(s, ticket=ticket, code=code_at(secret, clock), ctx=HOME)


async def test_garbage_codes_are_just_wrong(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await make_user(q, s)
        await enroll(q, s, clock)
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        for bad in ("", "abc", "12345", "1234567", "   ", "zzzzzz-zzzzzz"):
            with pytest.raises(InvalidCredentials):
                await q.mfa.complete_login(s, ticket=ticket, code=bad, ctx=HOME)


async def test_a_disabled_user_cannot_finish_a_login(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await make_user(q, s)
        _, _, secret, _ = await enroll(q, s, clock)
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        await q.accounts.disable_user(s, user.id)
        with pytest.raises(InvalidCredentials):
            await q.mfa.complete_login(s, ticket=ticket, code=code_at(secret, clock))


async def test_concurrent_use_of_one_code_has_one_winner(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as probe:
        if probe.bind.dialect.name == "sqlite":  # type: ignore[union-attr]
            pytest.skip("needs real Postgres: the SQLite test engine shares one connection")
        await make_user(q, probe)
        _, _, secret, _ = await enroll(q, probe, clock)
        tickets = [
            (await q.sessions.login(probe, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
            for _ in range(5)
        ]
    code = code_at(secret, clock)

    async def attempt(ticket: str):  # type: ignore[no-untyped-def]
        async with session_factory() as s:
            return await q.mfa.complete_login(s, ticket=ticket, code=code, ctx=HOME)

    results = await asyncio.gather(*(attempt(t) for t in tickets), return_exceptions=True)
    assert sum(not isinstance(r, Exception) for r in results) == 1


# ---- recovery codes ----


async def test_recovery_code_works_once_and_is_forgiving_about_format(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        user = await make_user(q, s)
        _, _, _, codes = await enroll(q, s, clock)
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        messy = " " + codes[0].upper().replace("-", " ") + " "
        result = await q.mfa.complete_login(s, ticket=ticket, code=messy, ctx=HOME)
        assert result.status == "ok"
        assert await unused_codes(s, user.id) == 9
        ticket2 = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        with pytest.raises(InvalidCredentials):
            await q.mfa.complete_login(s, ticket=ticket2, code=codes[0], ctx=HOME)  # used
        await q.mfa.complete_login(s, ticket=ticket2, code=codes[1], ctx=HOME)
        events = [r.event for r in (await s.execute(select(AuditLog))).scalars()]
        assert events.count("mfa.recovery_code_used") == 2


async def test_a_recovery_code_from_before_keyed_hashing_still_works_once(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    from qauth.tokens import hash_token

    async with session_factory() as s:
        user = await make_user(q, s)
        await enroll(q, s, clock)
        old = "0a1b2c-3d4e5f"
        row = (await s.execute(select(RecoveryCode).where(RecoveryCode.user_id == user.id))).scalars().first()
        row.code_hash = hash_token(old.replace("-", ""))
        await s.commit()
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        assert (await q.mfa.complete_login(s, ticket=ticket, code=old, ctx=HOME)).status == "ok"
        ticket2 = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        with pytest.raises(InvalidCredentials):
            await q.mfa.complete_login(s, ticket=ticket2, code=old, ctx=HOME)


async def test_regenerating_recovery_codes_kills_the_old_ones(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await make_user(q, s)
        principal, _, secret, old = await enroll(q, s, clock)
        with pytest.raises(AuthError) as err:
            await q.mfa.regenerate_recovery_codes(s, principal, code="")
        assert err.value.code == "mfa_required"
        new = await q.mfa.regenerate_recovery_codes(s, principal, code=code_at(secret, clock))
        assert len(new) == 10 and not set(new) & set(old)
        names = set((await s.execute(select(AuditLog.event))).scalars())
        assert "mfa.recovery_codes_regenerated" in names
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        with pytest.raises(InvalidCredentials):
            await q.mfa.complete_login(s, ticket=ticket, code=old[0], ctx=HOME)
        await q.mfa.complete_login(s, ticket=ticket, code=new[0], ctx=HOME)


# ---- sensitive actions need a code ----


async def test_change_password_needs_a_code_when_mfa_is_on(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await make_user(q, s)
        principal, _, secret, _ = await enroll(q, s, clock)
        with pytest.raises(AuthError) as err:
            await q.credentials.change_password(s, principal, current_password=PW, new_password=NEW)
        assert err.value.code == "mfa_required"
        with pytest.raises(InvalidCredentials):
            await q.credentials.change_password(
                s, principal, current_password=PW, new_password=NEW, mfa_code="000000"
            )
        await q.credentials.change_password(
            s, principal, current_password=PW, new_password=NEW, mfa_code=code_at(secret, clock)
        )
        assert (
            await q.sessions.login(s, email=EMAIL, password=NEW, ctx=HOME)
        ).status == "mfa_required"


async def test_disable_needs_password_and_code_and_ends_other_sessions(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        user = await make_user(q, s)
        principal, tokens, secret, _ = await enroll(q, s, clock)
        other = await login_with_mfa(q, s, secret, clock)
        clock.advance(seconds=30)
        with pytest.raises(InvalidCredentials):
            await q.mfa.disable(
                s, principal, password="wrong wrong wrong", code=code_at(secret, clock)
            )
        with pytest.raises(AuthError):
            await q.mfa.disable(s, principal, password=PW, code="")
        await q.mfa.disable(s, principal, password=PW, code=code_at(secret, clock))
        row = await s.get(User, user.id)
        assert not row.mfa_enabled and row.mfa_secret_enc is None
        assert await unused_codes(s, user.id) == 0
        await q.sessions.authenticate(s, tokens.access_token)  # this session stays
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, other.tokens.access_token)
        assert (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).status == "ok"
        with pytest.raises(AuthError) as err:
            await q.mfa.disable(s, principal, password=PW, code="000000")
        assert err.value.code == "mfa_not_enabled"


async def test_guessing_the_password_at_disable_is_throttled(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    q = make_qauth(login_attempts=3, lockout_seconds=600)
    async with session_factory() as s:
        await make_user(q, s)
        principal, _, secret, _ = await enroll(q, s, clock)
        for _ in range(3):
            with pytest.raises(InvalidCredentials):
                await q.mfa.disable(s, principal, password="wrong wrong wrong", code="000000")
        clock.advance(seconds=30)
        with pytest.raises(InvalidCredentials):  # the right password is refused while locked
            await q.mfa.disable(s, principal, password=PW, code=code_at(secret, clock))
        assert (await s.get(User, principal.user_id)).mfa_enabled
        clock.advance(seconds=601)
        await q.mfa.disable(s, principal, password=PW, code=code_at(secret, clock))


async def test_admin_reset_removes_mfa_and_ends_sessions(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        user = await make_user(q, s, is_admin=True)
        _, tokens, _, _ = await enroll(q, s, clock)
        clock.advance(days=30)  # long past the first grace period
        await q.mfa.admin_reset(s, user.id, actor=Actor("user", "boss", "boss@example.com"))
        row = await s.get(User, user.id)
        assert not row.mfa_enabled and row.mfa_grace_until == q.clock() + __import__(
            "datetime"
        ).timedelta(days=7)
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, tokens.access_token)
        assert (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).status == "ok"
        resets = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "mfa.reset"))).scalars().all()
        )
        assert [r.actor_email for r in resets] == ["boss@example.com"]


async def test_a_ticket_dies_when_the_sessions_are_reset(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        user = await make_user(q, s)
        _, _, secret, _ = await enroll(q, s, clock)
        ticket = (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).mfa_ticket
        await q.sessions.revoke_user_sessions(s, user.id, "password_reset")
        with pytest.raises(InvalidCredentials):
            await q.mfa.complete_login(s, ticket=ticket, code=code_at(secret, clock))


def test_non_ascii_digits_are_not_a_code() -> None:
    from qauth.security.mfa import _CODE

    assert _CODE.fullmatch("123456") and not _CODE.fullmatch("١٢٣٤٥٦")  # Arabic-Indic digits
