# SPDX-License-Identifier: Apache-2.0
"""Fixes from the rev 22 audit: SEC-439, SEC-440, SEC-442, SRV-374."""

import pytest
from sqlalchemy import select, update

from http_helpers import PW, Factory
from qauth.audit import Actor
from qauth.email import MemoryMailer
from qauth.errors import InvalidToken
from qauth.identity.accounts import InvitationInvalid
from qauth.models import AuthSession, EmailToken, User


async def _login(q, s, email):  # type: ignore[no-untyped-def]
    login = await q.sessions.login(s, email=email, password=PW, ctx=q_ctx())
    return await q.sessions.authenticate(s, login.tokens.access_token), login


def q_ctx():  # type: ignore[no-untyped-def]
    from qauth.config import RequestContext

    return RequestContext(ip="203.0.113.7", user_agent="test")


async def test_a_pending_email_change_dies_with_a_password_change(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    """SEC-439"""
    q = make_qauth(mailer=MemoryMailer())
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        principal, _ = await _login(q, s, "ann@example.com")
        await q.recovery.request_email_change(
            s, principal, new_email="evil@example.com", password=PW, ctx=q_ctx()
        )
        pending = (
            await s.execute(select(EmailToken).where(EmailToken.purpose == "change_email"))
        ).scalar_one()
        assert pending.used_at is None
        await q.credentials.apply_password(s, user, "A-new-Passw0rd-123", breached=False)
        await s.commit()
        await s.refresh(pending)
        assert pending.used_at is not None


async def test_a_role_invitation_dies_when_its_creator_can_no_longer_grant_it(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    """SEC-440"""
    q.registry.set_role("userdesk", ["qauth.user.manage"])  # a role with something to lose
    async with session_factory() as s:
        await q.accounts.create_user(
            s, email="root@example.com", password=PW, must_change_password=False, is_admin=True
        )
        boss = await q.accounts.create_user(
            s, email="boss@example.com", password=PW, must_change_password=False, is_admin=True
        )
        _, token = await q.invitations.create(
            s,
            role="userdesk",
            actor=Actor("user", str(boss.id), boss.email),
        )
        await s.execute(update(User).where(User.id == boss.id).values(is_admin=False))
        await s.commit()
        with pytest.raises(InvitationInvalid):
            await q.accounts.register(s, token=token, email="new@example.com", password=PW)


async def test_erasing_an_admin_ends_the_support_sessions_they_ran(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    """SEC-442"""
    q = make_qauth(impersonation_enabled=True, mailer=MemoryMailer())
    async with session_factory() as s:
        admin = await q.accounts.create_user(
            s, email="root@example.com", password=PW, is_admin=True, must_change_password=False
        )
        await q.accounts.create_user(
            s, email="two@example.com", password=PW, is_admin=True, must_change_password=False
        )
        ann = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        principal, _ = await _login(q, s, "root@example.com")
        await q.stepup.perform(s, principal, password=PW)
        fresh, _ = await _login(q, s, "root@example.com")
        await q.stepup.perform(s, fresh, password=PW)
        result = await q.impersonation.start(
            s, await _stepped(q, s), ann.id, reason="support ticket 4411", ctx=q_ctx()
        )
        await q.sessions.authenticate(s, result.access_token)
        await q.privacy.delete_user(s, admin.id)
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, result.access_token)
        rows = (
            (await s.execute(select(AuthSession).where(AuthSession.user_id == ann.id)))
            .scalars()
            .all()
        )
        assert rows and all(r.revoked_at is not None for r in rows)


async def _stepped(q, s):  # type: ignore[no-untyped-def]
    principal, login = await _login(q, s, "root@example.com")
    await q.stepup.perform(s, principal, password=PW)
    return await q.sessions.authenticate(s, login.tokens.access_token)


async def test_the_session_list_leaves_out_ended_sessions(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    """SRV-374"""
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        await _login(q, s, "ann@example.com")
        old, _ = await _login(q, s, "ann@example.com")
        await s.execute(
            update(AuthSession).where(AuthSession.id == old.session_id).values(expires_at=q.clock())
        )
        await s.commit()
        listed = await q.sessions.list_sessions(s, user.id)
        assert len(listed) == 1 and listed[0].id != old.session_id
