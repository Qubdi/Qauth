# SPDX-License-Identifier: Apache-2.0
import pyotp
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.config import RequestContext
from qauth.errors import AuthError, Forbidden, InvalidCredentials, InvalidToken
from qauth.models import AuditLog, User
from qauth.principal import Principal

PW = "Correct-horse-battery-9"
EMAIL = "ann@example.com"
HOME = RequestContext(ip="198.51.100.1")
Factory = async_sessionmaker[AsyncSession]


async def user_and_principal(q, s, email=EMAIL, **kw):  # type: ignore[no-untyped-def]
    user = await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, **kw
    )
    result = await q.sessions.login(s, email=email, password=PW, ctx=HOME)
    principal = await q.sessions.authenticate(s, result.tokens.access_token)
    return user, principal, result


async def enroll(q, s, principal, clock) -> str:  # type: ignore[no-untyped-def]
    start = await q.mfa.begin_enrollment(s, principal)
    await q.mfa.confirm_enrollment(
        s, principal, pyotp.TOTP(start.secret).at(int(clock().timestamp()))
    )
    clock.advance(seconds=30)
    return start.secret


def totp(secret: str, clock) -> str:  # type: ignore[no-untyped-def]
    return pyotp.TOTP(secret).at(int(clock().timestamp()))


# ---- MFA enforcement ----


async def test_admin_has_a_grace_period_then_must_enroll(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _user, principal, result = await user_and_principal(q, s, is_admin=True)
        assert not principal.restricted and not result.mfa_enrollment_required
        clock.advance(days=6)
        assert not (
            await q.sessions.authenticate(
                s,
                (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).tokens.access_token,
            )
        ).restricted
        clock.advance(days=2)  # grace (7 days) is over
        again = await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        assert again.mfa_enrollment_required
        restricted = await q.sessions.authenticate(s, again.tokens.access_token)
        assert restricted.restricted
        with pytest.raises(Forbidden) as err:
            q.accounts.assert_not_restricted(restricted)
        assert err.value.code == "mfa_enrollment_required"
        # a restricted session can still enroll, and is then free
        await enroll(q, s, restricted, clock)
        cleared = await q.sessions.authenticate(s, again.tokens.access_token)
        assert not cleared.restricted and cleared.mfa_enabled
        q.accounts.assert_not_restricted(cleared)


async def test_ordinary_users_are_never_restricted(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, _principal, _ = await user_and_principal(q, s)
        clock.advance(days=400)
        result = await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        assert not result.mfa_enrollment_required
        assert not (await q.sessions.authenticate(s, result.tokens.access_token)).restricted


async def test_enforcement_can_be_switched_off(make_qauth, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(mfa_admins_required=False)
    async with session_factory() as s:
        await user_and_principal(q, s, is_admin=True)
        clock.advance(days=30)
        assert not (
            await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        ).mfa_enrollment_required


async def test_holders_of_required_roles_get_a_grace_period_too(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        _, token = await q.invitations.create(
            s, role="owner", scope_type="workspace", scope_id="w1"
        )
        user = await q.accounts.register(s, token=token, email=EMAIL, password=PW)
        assert user.mfa_grace_until == q.clock() + __import__("datetime").timedelta(days=7)
        assert not (await q.accounts.mfa_enrollment_required(s, user))
        clock.advance(days=8)
        assert await q.accounts.mfa_enrollment_required(s, user)
        _, member_token = await q.invitations.create(s, role="member")
        member = await q.accounts.register(
            s, token=member_token, email="m@example.com", password=PW
        )
        assert member.mfa_grace_until is None and not await q.accounts.mfa_enrollment_required(
            s, member
        )


async def test_the_required_roles_are_configurable(
    make_qauth, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(mfa_required_roles=frozenset({"viewer"}))
    async with session_factory() as s:
        _, token = await q.invitations.create(s, role="viewer")
        user = await q.accounts.register(s, token=token, email=EMAIL, password=PW)
        clock.advance(days=8)
        assert await q.accounts.mfa_enrollment_required(s, user)
        _, owner_token = await q.invitations.create(s, role="owner")
        owner = await q.accounts.register(s, token=owner_token, email="o@example.com", password=PW)
        assert not await q.accounts.mfa_enrollment_required(s, owner)  # owner is no longer listed


async def test_admin_reset_gives_an_admin_a_fresh_grace_period(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        user, principal, _ = await user_and_principal(q, s, is_admin=True)
        await enroll(q, s, principal, clock)
        clock.advance(days=30)
        await q.mfa.admin_reset(s, user.id)
        fresh = await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        assert not fresh.mfa_enrollment_required  # a new week to enroll
        clock.advance(days=8)
        assert (
            await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        ).mfa_enrollment_required


# ---- step-up ----


async def test_step_up_window(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, result = await user_and_principal(q, s)
        with pytest.raises(AuthError) as err:
            q.stepup.require(principal)
        assert (err.value.code, err.value.status) == ("step_up_required", 403)

        at = await q.stepup.perform(s, principal, password=PW, ctx=HOME)
        assert at == q.clock()
        fresh = await q.sessions.authenticate(s, result.tokens.access_token)
        q.stepup.require(fresh)  # inside the 5 minute window
        clock.advance(seconds=299)
        q.stepup.require(await q.sessions.authenticate(s, result.tokens.access_token))
        clock.advance(seconds=2)  # 301 s
        with pytest.raises(AuthError):
            q.stepup.require(await q.sessions.authenticate(s, result.tokens.access_token))
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "auth.step_up")))
            .scalars()
            .all()
        )
        assert [r.outcome for r in rows] == ["success"]


async def test_a_permission_can_demand_a_fresher_step_up(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, result = await user_and_principal(q, s)
        await q.stepup.perform(s, principal, password=PW)
        clock.advance(seconds=60)
        current = await q.sessions.authenticate(s, result.tokens.access_token)
        q.stepup.require(current, max_age=120)
        with pytest.raises(AuthError):
            q.stepup.require(current, max_age=30)
        assert q.stepup.is_fresh(current) and not q.stepup.is_fresh(current, max_age=10)


async def test_step_up_belongs_to_one_session(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, laptop, _ = await user_and_principal(q, s)
        other = await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        await q.stepup.perform(s, laptop, password=PW)
        phone = await q.sessions.authenticate(s, other.tokens.access_token)
        with pytest.raises(AuthError):
            q.stepup.require(phone)  # stepping up on the laptop does not cover the phone


async def test_wrong_password_does_not_step_up_and_is_throttled(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(login_attempts=3)
    async with session_factory() as s:
        _, principal, result = await user_and_principal(q, s)
        for _ in range(3):
            with pytest.raises(InvalidCredentials):
                await q.stepup.perform(s, principal, password="wrong wrong wrong")
        with pytest.raises(InvalidCredentials):  # locked: the right password is refused too
            await q.stepup.perform(s, principal, password=PW)
        with pytest.raises(AuthError):
            q.stepup.require(await q.sessions.authenticate(s, result.tokens.access_token))
        failures = (
            (
                await s.execute(
                    select(AuditLog).where(
                        AuditLog.event == "auth.step_up", AuditLog.outcome == "failure"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(failures) == 4


async def test_step_up_needs_a_code_when_mfa_is_on(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, result = await user_and_principal(q, s)
        secret = await enroll(q, s, principal, clock)
        with pytest.raises(AuthError) as err:
            await q.stepup.perform(s, principal, password=PW)
        assert err.value.code == "mfa_required"
        with pytest.raises(InvalidCredentials):
            await q.stepup.perform(s, principal, password=PW, mfa_code="000000")
        await q.stepup.perform(s, principal, password=PW, mfa_code=totp(secret, clock))
        q.stepup.require(await q.sessions.authenticate(s, result.tokens.access_token))


async def test_api_tokens_can_never_step_up() -> None:
    import uuid

    from qauth import Qauth, QauthConfig

    q = Qauth(QauthConfig(secret_key="k" * 32))
    token_principal = Principal(
        kind="token", user_id=uuid.uuid4(), email="a@b.co", scopes=frozenset({"*"})
    )
    with pytest.raises(Forbidden) as err:
        q.stepup.require(token_principal)
    assert err.value.code == "step_up_not_available_for_tokens"
    assert not q.stepup.is_fresh(token_principal)


async def test_a_revoked_session_cannot_step_up(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, _ = await user_and_principal(q, s)
        await q.sessions.logout(s, principal)
        with pytest.raises(InvalidToken):
            await q.stepup.perform(s, principal, password=PW)
        assert (await s.execute(select(User))).scalars().first().email == EMAIL
