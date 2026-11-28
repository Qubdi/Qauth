# SPDX-License-Identifier: Apache-2.0
import asyncio
import hashlib

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.audit import Actor
from qauth.config import RequestContext
from qauth.errors import AuthError, Conflict, Forbidden, WeakPassword
from qauth.identity.accounts import InvitationInvalid
from qauth.models import (
    AuditLog,
    Invitation,
    InvitationRedemption,
    RoleAssignment,
    User,
)

PW = "Correct-horse-battery-9"
Factory = async_sessionmaker[AsyncSession]


async def count(s: AsyncSession, model: type) -> int:
    return (await s.execute(select(func.count()).select_from(model))).scalar_one()


async def audit_events(s: AsyncSession) -> list[str]:
    return [r.event for r in (await s.execute(select(AuditLog).order_by(AuditLog.id))).scalars()]


async def bootstrap(q, s, email="Root@Example.com", **kw):  # type: ignore[no-untyped-def]
    return await q.accounts.bootstrap(s, email=email, password=PW, **kw)


# ---- bootstrap ----


async def test_bootstrap_creates_the_instance_admin(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await bootstrap(q, s, display_name="  Root  ")
        assert user.email == "root@example.com" and user.display_name == "Root"
        assert user.is_admin and user.status == "active" and not user.must_change_password
        assert user.password_hash and user.password_hash.startswith("$argon2id$")
        assert user.mfa_grace_until == q.clock() + __import__("datetime").timedelta(days=7)
        assert await audit_events(s) == ["user.bootstrap"]


async def test_bootstrap_works_only_once(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await bootstrap(q, s)
        with pytest.raises(Forbidden) as err:
            await bootstrap(q, s, email="second@example.com")
        assert err.value.code == "signup_disabled"
        assert await count(s, User) == 1


async def test_bootstrap_needs_the_setup_token_when_configured(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(setup_token="s3cret-setup-token-0123456789abcdef")
    async with session_factory() as s:
        for bad in (None, "", "wrong"):
            with pytest.raises(Forbidden) as err:
                await bootstrap(q, s, setup_token=bad)
            assert err.value.code == "setup_token_invalid"
        assert await count(s, User) == 0
        assert (await audit_events(s)).count("user.bootstrap") == 3  # failures are recorded
        await bootstrap(q, s, setup_token="s3cret-setup-token-0123456789abcdef")
        assert await count(s, User) == 1


async def test_bootstrap_is_refused_without_a_setup_token_unless_allowed(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(allow_open_bootstrap=False)
    async with session_factory() as s:
        with pytest.raises(Forbidden) as err:
            await bootstrap(q, s)
        assert err.value.code == "setup_token_required"
        assert await count(s, User) == 0


async def test_setup_token_guesses_are_limited_per_address(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(setup_token="s3cret-setup-token-0123456789abcdef", login_attempts=3)
    async with session_factory() as s:
        for _ in range(3):
            with pytest.raises(Forbidden):
                await bootstrap(q, s, setup_token="wrong")
        with pytest.raises(AuthError) as err:  # the right token is not even compared now
            await bootstrap(q, s, setup_token="s3cret-setup-token-0123456789abcdef")
        assert err.value.code == "rate_limited" and err.value.status == 429
        assert await count(s, User) == 0


async def test_failed_bootstrap_keeps_the_door_open(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        with pytest.raises(WeakPassword):
            await q.accounts.bootstrap(s, email="root@example.com", password="short")
        with pytest.raises(AuthError) as err:
            await q.accounts.bootstrap(s, email="not-an-email", password=PW)
        assert err.value.code == "invalid_email"
        await bootstrap(q, s)  # still possible
        assert await count(s, User) == 1


async def test_parallel_bootstraps_have_one_winner(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as probe:
        if probe.bind.dialect.name == "sqlite":  # type: ignore[union-attr]
            pytest.skip("needs real Postgres: the SQLite test engine shares one connection")

    async def attempt(i: int):  # type: ignore[no-untyped-def]
        async with session_factory() as s:
            return await q.accounts.bootstrap(s, email=f"root{i}@example.com", password=PW)

    results = await asyncio.gather(*(attempt(i) for i in range(8)), return_exceptions=True)
    assert sum(isinstance(r, User) for r in results) == 1
    assert all(isinstance(r, Forbidden) for r in results if not isinstance(r, User))


# ---- admin-created users ----


async def test_admin_created_user_must_change_the_temporary_password(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        admin = await bootstrap(q, s)
        user = await q.accounts.create_user(
            s,
            email="New@Example.com",
            password=PW,
            display_name="New",
            actor=Actor("user", str(admin.id), admin.email),
        )
        assert user.must_change_password and not user.is_admin and user.mfa_grace_until is None
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "user.created_by_admin")))
            .scalars()
            .all()
        )
        assert [r.actor_id for r in rows] == [str(admin.id)]


async def test_admin_created_user_without_password_is_sso_only(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        user = await q.accounts.create_user(s, email="sso@example.com", password=None)
        assert user.password_hash is None and not user.must_change_password


async def test_admin_created_user_rules(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await q.accounts.create_user(s, email="a@example.com", password=PW)
        with pytest.raises(Conflict) as err:
            await q.accounts.create_user(s, email="A@EXAMPLE.COM", password=PW)
        assert err.value.code == "email_taken"
        with pytest.raises(WeakPassword):
            await q.accounts.create_user(s, email="b@example.com", password="weak")
        admin = await q.accounts.create_user(s, email="c@example.com", password=PW, is_admin=True)
        assert admin.is_admin and admin.mfa_grace_until is not None


# ---- creating invitations ----


async def test_invitation_token_is_shown_once_and_only_its_hash_is_stored(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        _inv, token = await q.invitations.create(s, role="member")
        assert token.startswith("qi_") and len(token) > 40
        row = (await s.execute(select(Invitation))).scalar_one()
        assert (
            token not in str(row.__dict__)
            and row.token_hash == hashlib.sha256(token.encode()).hexdigest()
        )
        assert row.max_uses == 1 and row.uses == 0
        assert row.expires_at == q.clock() + __import__("datetime").timedelta(days=7)
        assert "invitation.created" in await audit_events(s)


async def test_invitation_options_are_validated(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        for kwargs, code in (
            ({"role": "ghost"}, "unknown_role"),
            ({"max_uses": 0}, "invalid_max_uses"),
            ({"ttl_days": 0}, "invalid_ttl"),
            ({"ttl_days": 400}, "invalid_ttl"),
            ({"email": "nope"}, "invalid_email"),
        ):
            with pytest.raises(AuthError) as err:
                await q.invitations.create(s, **kwargs)
            assert err.value.code == code
        assert await count(s, Invitation) == 0


async def test_list_revoke_and_active_filter(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        keep, _ = await q.invitations.create(s)
        gone, _ = await q.invitations.create(s)
        await q.invitations.revoke(s, gone.id)
        await q.invitations.revoke(s, gone.id)  # revoking twice is harmless
        assert len(await q.invitations.list(s)) == 2
        assert [i.id for i in await q.invitations.list(s, active_only=True)] == [keep.id]
        with pytest.raises(AuthError) as err:
            await q.invitations.revoke(s, __import__("uuid").uuid4())
        assert err.value.status == 404


# ---- registering with an invitation ----


async def register(q, s, token, email="new@example.com", **kw):  # type: ignore[no-untyped-def]
    return await q.accounts.register(s, token=token, email=email, password=PW, **kw)


async def test_registration_creates_user_role_and_redemption(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    seen = []
    q.events.on("role.changed", lambda **kw: seen.append(kw))
    async with session_factory() as s:
        inv, token = await q.invitations.create(
            s, role="member", scope_type="workspace", scope_id="w1"
        )
        user = await register(q, s, token, display_name="Ann")
        assert user.email == "new@example.com" and not user.is_admin
        assert user.must_change_password is False
        refreshed = await s.get(Invitation, inv.id)
        assert refreshed.uses == 1
        (assignment,) = (await s.execute(select(RoleAssignment))).scalars().all()
        assert (assignment.user_id, assignment.role, assignment.scope_id) == (
            user.id,
            "member",
            "w1",
        )
        ((redemption, who),) = await q.invitations.redemptions(s, inv.id)
        assert redemption.user_id == user.id and who.email == "new@example.com"
        events = await audit_events(s)
        assert "user.registered" in events and "invitation.redeemed" in events
    assert seen and seen[0]["action"] == "assigned" and seen[0]["role"] == "member"


async def test_invitation_for_a_taken_address_answers_like_a_new_one_when_mail_works(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    """SEC-126: no email_taken from an invitation when mail works; the owner is told, nothing is consumed."""
    from qauth.email import MemoryMailer
    from qauth.models import OutboxMessage

    q = make_qauth(mailer=MemoryMailer())
    async with session_factory() as s:
        await q.accounts.create_user(s, email="taken@example.com", password=PW)
        inv, token = await q.invitations.create(s)
        inv_id = inv.id
        stand_in = await register(q, s, token, email="taken@example.com")
        assert stand_in.email == "taken@example.com"
        assert (await s.get(Invitation, inv_id)).uses == 0
        assert await count(s, User) == 1
        subjects = (await s.execute(select(OutboxMessage.subject))).scalars().all()
        assert any("tried to register" in x for x in subjects)


async def test_one_use_invitation_cannot_be_reused(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, token = await q.invitations.create(s)
        await register(q, s, token)
        with pytest.raises(InvitationInvalid):
            await register(q, s, token, email="other@example.com")
        assert await count(s, User) == 1


async def test_multi_use_invitation_allows_exactly_max_uses(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        _, token = await q.invitations.create(s, max_uses=3)
        for i in range(3):
            await register(q, s, token, email=f"u{i}@example.com")
        with pytest.raises(InvitationInvalid):
            await register(q, s, token, email="u3@example.com")
        assert await count(s, InvitationRedemption) == 3


async def test_every_bad_invitation_looks_the_same(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        inv_revoked, t_revoked = await q.invitations.create(s)
        await q.invitations.revoke(s, inv_revoked.id)
        _, t_expired = await q.invitations.create(s, ttl_days=1)
        _, t_bound = await q.invitations.create(s, email="bound@example.com")
        _, t_used = await q.invitations.create(s)
        await register(q, s, t_used, email="first@example.com")
        clock.advance(days=2)
        failures = []
        for token, email in (
            ("qi_unknown", "x@example.com"),
            (t_revoked, "x@example.com"),
            (t_expired, "x@example.com"),
            (t_used, "x@example.com"),
            (t_bound, "someone-else@example.com"),
        ):
            with pytest.raises(InvitationInvalid) as err:
                await register(q, s, token, email=email)
            failures.append((err.value.code, err.value.status, str(err.value)))
        assert len(set(failures)) == 1  # identical code, status and message
        reasons = [
            r.details.get("reason")
            for r in (
                await s.execute(select(AuditLog).where(AuditLog.event == "invitation.rejected"))
            ).scalars()
        ]
        assert reasons == [
            "unknown",
            "revoked",
            "expired",
            "used_up",
            "email_mismatch",
        ]  # audit knows


async def test_email_bound_invitation_accepts_its_email_case_insensitively(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        _, token = await q.invitations.create(s, email="Bound@Example.com")
        user = await register(q, s, token, email=" BOUND@example.COM ")
        assert user.email == "bound@example.com"


async def test_weak_password_or_taken_email_does_not_burn_the_invitation(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        await q.accounts.create_user(s, email="taken@example.com", password=PW)
        inv, token = await q.invitations.create(s)
        inv_id = inv.id
        with pytest.raises(WeakPassword):
            await q.accounts.register(s, token=token, email="ok@example.com", password="weak")
        with pytest.raises(Conflict):
            await register(q, s, token, email="taken@example.com")
        assert (await s.get(Invitation, inv_id)).uses == 0
        await register(q, s, token, email="ok@example.com")  # still usable


async def test_invitation_can_make_an_admin(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, token = await q.invitations.create(s, make_admin=True)
        user = await register(q, s, token)
        assert user.is_admin and user.mfa_grace_until is not None


async def test_closed_signup_blocks_even_valid_invitations(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(signup_mode="closed")
    async with session_factory() as s:
        _, token = await q.invitations.create(s)
        with pytest.raises(Forbidden) as err:
            await register(q, s, token)
        assert err.value.code == "signup_disabled" and await count(s, User) == 0


async def test_redemption_attempts_are_rate_limited_per_address(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(redeem_attempts=3)
    here, elsewhere = RequestContext(ip="203.0.113.7"), RequestContext(ip="203.0.113.8")
    async with session_factory() as s:
        for _ in range(3):
            with pytest.raises(InvitationInvalid):
                await register(q, s, "qi_guess", ctx=here)
        with pytest.raises(AuthError) as err:
            await register(q, s, "qi_guess", ctx=here)
        assert (err.value.code, err.value.status) == ("rate_limited", 429)
        with pytest.raises(InvitationInvalid):  # another address is unaffected
            await register(q, s, "qi_guess", ctx=elsewhere)


async def test_parallel_redemptions_of_a_one_use_invitation_have_one_winner(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as probe:
        if probe.bind.dialect.name == "sqlite":  # type: ignore[union-attr]
            pytest.skip("needs real Postgres: the SQLite test engine shares one connection")
        _, token = await q.invitations.create(probe)

    async def attempt(i: int):  # type: ignore[no-untyped-def]
        async with session_factory() as s:
            return await q.accounts.register(
                s, token=token, email=f"racer{i}@example.com", password=PW
            )

    results = await asyncio.gather(*(attempt(i) for i in range(8)), return_exceptions=True)
    assert sum(isinstance(r, User) for r in results) == 1
    assert all(isinstance(r, InvitationInvalid) for r in results if not isinstance(r, User))
    async with session_factory() as s:
        assert await count(s, User) == 1 and await count(s, InvitationRedemption) == 1


async def test_a_session_that_expires_on_commit_is_refused_with_a_clear_message(  # type: ignore[no-untyped-def]
    q, raw_engine
) -> None:
    from qauth.migrations import migrate

    await migrate(raw_engine)
    bad_factory = async_sessionmaker(raw_engine)  # SQLAlchemy's default: expire_on_commit=True
    async with bad_factory() as s:
        with pytest.raises(RuntimeError, match="expire_on_commit=False"):
            await q.accounts.bootstrap(s, email="root@example.com", password=PW)


def test_emails_are_normalised_and_list_syntax_is_refused() -> None:
    from qauth.identity.accounts import normalize_email

    assert normalize_email("  Ａnn@Example.COM ") == "ann@example.com"  # fullwidth A
    for bad in (
        "a,b@example.com",
        "a@example.com,b@example.com",
        "<a@example.com>",
        "a;b@example.com",
    ):
        with pytest.raises(AuthError):
            normalize_email(bad)
