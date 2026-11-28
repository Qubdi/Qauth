# SPDX-License-Identifier: Apache-2.0
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.audit import Actor
from qauth.config import RequestContext
from qauth.errors import (
    AuthError,
    Conflict,
    InvalidCredentials,
    InvalidToken,
    NotFound,
    WeakPassword,
)
from qauth.models import AuditLog, OutboxMessage, User

PW = "Correct-horse-battery-9"
NEW = "A-different-long-passphrase-2"
EMAIL = "ann@example.com"
HOME = RequestContext(ip="198.51.100.1")
Factory = async_sessionmaker[AsyncSession]


async def setup_user(q, s, *, temporary=False):  # type: ignore[no-untyped-def]
    user = await q.accounts.create_user(s, email=EMAIL, password=PW, must_change_password=temporary)
    return user


async def sign_in(q, s, password=PW):  # type: ignore[no-untyped-def]
    result = await q.sessions.login(s, email=EMAIL, password=password, ctx=HOME)
    principal = await q.sessions.authenticate(s, result.tokens.access_token)
    return result.tokens, principal


async def test_change_password_keeps_this_session_and_ends_the_others(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    seen = []
    q.events.on("session.revoked", lambda **kw: seen.append(kw))
    async with session_factory() as s:
        await setup_user(q, s)
        laptop, principal = await sign_in(q, s)
        phone, _ = await sign_in(q, s)
        await q.credentials.change_password(
            s, principal, current_password=PW, new_password=NEW, ctx=HOME
        )
        await q.sessions.authenticate(s, laptop.access_token)  # this device stays signed in
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, phone.access_token)
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, phone.refresh_token)
        with pytest.raises(InvalidCredentials):
            await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)  # old password is dead
        assert (await q.sessions.login(s, email=EMAIL, password=NEW, ctx=HOME)).status == "ok"
    assert seen[0]["reason"] == "password_changed" and seen[0]["session_ids"] == [phone.session_id]


async def test_audit_never_contains_a_password(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await setup_user(q, s)
        _, principal = await sign_in(q, s)
        await q.credentials.change_password(s, principal, current_password=PW, new_password=NEW)
        dump = " ".join(str(r.details) for r in (await s.execute(select(AuditLog))).scalars())
        assert PW not in dump and NEW not in dump
        events = [r.event for r in (await s.execute(select(AuditLog))).scalars()]
        assert "password.changed" in events


async def test_changing_a_temporary_password_clears_the_flag(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        await setup_user(q, s, temporary=True)
        tokens, principal = await sign_in(q, s)
        assert principal.must_change_password
        await q.credentials.change_password(s, principal, current_password=PW, new_password=NEW)
        again = await q.sessions.authenticate(s, tokens.access_token)
        assert not again.must_change_password


async def test_wrong_current_password_is_refused_and_counted(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(login_attempts=3)
    async with session_factory() as s:
        await setup_user(q, s)
        _, principal = await sign_in(q, s)
        for _ in range(3):
            with pytest.raises(InvalidCredentials):
                await q.credentials.change_password(
                    s, principal, current_password="wrong wrong wrong", new_password=NEW
                )
        with pytest.raises(InvalidCredentials):  # locked: even the right password is refused
            await q.credentials.change_password(s, principal, current_password=PW, new_password=NEW)
        assert (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).status == "ok"


async def test_new_password_rules(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await setup_user(q, s)
        _, principal = await sign_in(q, s)
        with pytest.raises(WeakPassword) as err:
            await q.credentials.change_password(
                s, principal, current_password=PW, new_password="short"
            )
        assert err.value.rules == ["min_length", "uppercase", "number", "symbol"]
        with pytest.raises(AuthError) as err2:
            await q.credentials.change_password(s, principal, current_password=PW, new_password=PW)
        assert err2.value.code == "password_unchanged"
        # nothing changed: the old password still works and no session was ended
        await q.sessions.authenticate(s, (await sign_in(q, s))[0].access_token)


async def test_admin_reset_sets_a_temporary_password_and_ends_all_sessions(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        user = await setup_user(q, s)
        old, _ = await sign_in(q, s)
        temp = await q.credentials.admin_reset_password(
            s, user.id, actor=Actor("user", "admin-id", "admin@example.com"), ctx=HOME
        )
        assert q.policy.check(temp, EMAIL) == []  # generated passwords obey the rules
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, old.access_token)
        with pytest.raises(InvalidCredentials):
            await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        result = await q.sessions.login(s, email=EMAIL, password=temp, ctx=HOME)
        assert result.status == "ok" and result.must_change_password
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "password.reset_by_admin")))
            .scalars()
            .all()
        )
        assert [r.actor_email for r in rows] == ["admin@example.com"]
        assert temp not in str(rows[0].details)


async def test_admin_reset_notifies_the_person_and_refuses_sso_only_accounts(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        uid = (await setup_user(q, s)).id
        await q.credentials.admin_reset_password(s, uid)
        link = await q.recovery.admin_reset_link(s, uid)
        assert link
        subjects = [m.subject for m in (await s.execute(select(OutboxMessage))).scalars()]
        assert any("reset by an administrator" in t for t in subjects)
        assert any("reset link was issued" in t for t in subjects)
        row = await s.get(User, uid)
        row.password_hash = None  # signs in only through single sign-on
        await s.commit()
        with pytest.raises(Conflict) as err:
            await q.credentials.admin_reset_password(s, uid)
        assert err.value.code == "no_password_account"
        with pytest.raises(Conflict):
            await q.recovery.admin_reset_link(s, uid)
        assert (await s.get(User, uid)).password_hash is None


async def test_admin_reset_with_a_chosen_password_is_validated(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        user = await setup_user(q, s)
        with pytest.raises(WeakPassword):
            await q.credentials.admin_reset_password(s, user.id, new_password="weak")
        assert await q.credentials.admin_reset_password(s, user.id, new_password=NEW) == NEW
        with pytest.raises(NotFound):
            await q.credentials.admin_reset_password(s, __import__("uuid").uuid4())


async def test_changing_the_password_also_ends_api_tokens(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await setup_user(q, s)
        await q.rbac.assign(s, user.id, "member", __import__("qauth").Scope("workspace", "w1"))
        _, principal = await sign_in(q, s)
        _, secret = await q.api_tokens.create(
            s, principal, name="ci", scopes=["qauth.audit.read"], ctx=HOME
        )
        await q.authenticate(s, secret)
        await q.credentials.change_password(
            s, principal, current_password=PW, new_password=NEW, ctx=HOME
        )
        with pytest.raises(InvalidToken):
            await q.authenticate(s, secret)
