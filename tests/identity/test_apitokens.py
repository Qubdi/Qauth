# SPDX-License-Identifier: Apache-2.0
import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Scope
from qauth.audit import Actor
from qauth.config import RequestContext
from qauth.errors import AuthError, Forbidden, InvalidToken, NotFound
from qauth.models import ApiToken, AuditLog
from qauth.principal import Principal
from qauth.tokens import hash_token

PW = "Correct-horse-battery-9"
HOME = RequestContext(ip="198.51.100.1")
W1, W2 = Scope("workspace", "w1"), Scope("workspace", "w2")
Factory = async_sessionmaker[AsyncSession]


@pytest.fixture
def qa(q):  # type: ignore[no-untyped-def]
    q.registry.register(
        "qplan",
        {
            "qplan.issue.create": "Create issues",
            "qplan.issue.delete": "Delete issues",
            "qplan.project.delete": "Delete projects",
        },
    )
    q.registry.set_role("member", ["qplan.issue.create"])
    q.registry.set_role("admin", ["qplan.*"])
    return q


async def person(q, s, email="ann@example.com", **kw):  # type: ignore[no-untyped-def]
    user = await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, **kw
    )
    result = await q.sessions.login(s, email=email, password=PW, ctx=HOME)
    return user, await q.sessions.authenticate(s, result.tokens.access_token)


async def make_token(q, s, principal, **kw):  # type: ignore[no-untyped-def]
    kw.setdefault("name", "ci")
    kw.setdefault("scopes", ["qplan.issue.create"])
    return await q.api_tokens.create(s, principal, **kw)


# ---- creating ----


async def test_token_is_shown_once_and_only_a_hash_is_stored(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, ann = await person(qa, s)
        row, token = await make_token(qa, s, ann, name="  deploy  ")
        prefix, secret = token.split("_", 2)[1:]
        assert token.startswith("q_") and len(prefix) == 8 and len(secret) >= 40
        stored = (await s.execute(select(ApiToken))).scalar_one()
        assert stored.name == "deploy" and stored.prefix == prefix
        assert stored.token_hash == hash_token(secret) and secret not in str(stored.__dict__)
        assert stored.expires_at == qa.clock() + __import__("datetime").timedelta(days=365)
        audit = (
            await s.execute(select(AuditLog).where(AuditLog.event == "api_token.created"))
        ).scalar_one()
        assert secret not in str(audit.details) and audit.details["scopes"] == [
            "qplan.issue.create"
        ]
        assert row.id == stored.id


async def test_creation_is_validated(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, ann = await person(qa, s)
        for kwargs, code in (
            ({"scopes": []}, "invalid_scope"),
            ({"scopes": ["qplan.issue.fly"]}, "invalid_scope"),
            ({"scopes": ["nothing.*"]}, "invalid_scope"),
            ({"name": "   "}, "invalid_name"),
            ({"name": "x" * 121}, "invalid_name"),
            ({"expires_in_days": 0}, "invalid_expiry"),
            ({"expires_in_days": 4000}, "invalid_expiry"),
            ({"expires_in_days": 366}, "invalid_expiry"),  # over api_token_max_days
            ({"expires_in_days": None}, "invalid_expiry"),  # a token must end
        ):
            with pytest.raises(AuthError) as err:
                await make_token(qa, s, ann, **kwargs)
            assert err.value.code == code, kwargs
        await make_token(qa, s, ann, scopes=["qplan.*"])  # patterns are fine
        await make_token(qa, s, ann, scopes=["*"], expires_in_days=365)


async def test_an_operator_can_allow_longer_or_endless_tokens(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(api_token_max_days=None)
    q.registry.register("qplan", {"qplan.issue.create": "Create issues"})
    async with session_factory() as s:
        _, ann = await person(q, s)
        row, _ = await make_token(q, s, ann, expires_in_days=None)
        assert row.expires_at is None
        await make_token(q, s, ann, expires_in_days=3650)


async def test_tokens_cannot_create_tokens_and_restricted_users_cannot_either(  # type: ignore[no-untyped-def]
    qa, session_factory: Factory
) -> None:
    async with session_factory() as s:
        _user, ann = await person(qa, s)
        _, token = await make_token(qa, s, ann)
        as_token = await qa.api_tokens.authenticate(s, token, ctx=HOME)
        with pytest.raises(Forbidden) as err:
            await make_token(qa, s, as_token)
        assert err.value.code == "tokens_cannot_create_tokens"
        restricted = Principal(**{**ann.__dict__, "restricted": True})
        with pytest.raises(Forbidden) as err2:
            await make_token(qa, s, restricted)
        assert err2.value.code == "mfa_enrollment_required"


# ---- authenticating ----


async def test_a_token_authenticates_as_a_token_principal(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, ann = await person(qa, s)
        row, token = await make_token(qa, s, ann, scopes=["qplan.*"], bound_scope=W1)
        p = await qa.api_tokens.authenticate(s, token, ctx=HOME)
        assert (p.kind, p.user_id, p.token_id) == ("token", user.id, row.id)
        assert p.scopes == frozenset({"qplan.*"}) and p.bound_scope == ("workspace", "w1")
        assert p.session_id is None and p.step_up_at is None
        assert (await s.get(ApiToken, row.id)).last_used_at == qa.clock()


async def test_last_used_is_written_at_most_every_interval(
    qa, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, ann = await person(qa, s)
        row, token = await make_token(qa, s, ann)
        first = qa.clock()
        await qa.api_tokens.authenticate(s, token, ctx=HOME)
        clock.advance(seconds=60)
        await qa.api_tokens.authenticate(s, token, ctx=HOME)
        await s.refresh(row)
        assert row.last_used_at == first
        clock.advance(seconds=300)
        await qa.api_tokens.authenticate(s, token, ctx=HOME)
        await s.refresh(row)
        assert row.last_used_at == qa.clock()


async def test_every_bad_token_looks_the_same(qa, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _user, ann = await person(qa, s)
        _, good = await make_token(qa, s, ann)
        prefix = good.split("_", 2)[1]
        revoked_row, revoked = await make_token(qa, s, ann)
        await qa.api_tokens.revoke(s, ann, revoked_row.id)
        _, expiring = await make_token(qa, s, ann, expires_in_days=1)
        clock.advance(days=2)
        seen = set()
        for bad in (
            f"q_{prefix}_wrong-secret",  # right prefix, wrong secret
            "q_abcdefgh_whatever",  # unknown prefix
            "q_short_x",
            "q_",
            "garbage",
            "",
            revoked,
            expiring,
        ):
            with pytest.raises(InvalidToken) as err:
                await qa.api_tokens.authenticate(
                    s, bad, ctx=RequestContext(ip=f"203.0.113.{len(seen)}")
                )
            seen.add((err.value.code, err.value.status, str(err.value)))
        assert len(seen) == 1
        await qa.api_tokens.authenticate(s, good, ctx=HOME)


async def test_a_disabled_owner_disables_the_token(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, ann = await person(qa, s)
        _, token = await make_token(qa, s, ann)
        await qa.accounts.disable_user(s, user.id)
        with pytest.raises(InvalidToken):
            await qa.api_tokens.authenticate(s, token, ctx=HOME)
        await qa.accounts.enable_user(s, user.id)
        await qa.api_tokens.authenticate(s, token, ctx=HOME)


async def test_repeated_failures_lock_that_address_only(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    qa = make_qauth(login_attempts=3)
    qa.registry.register("qplan", {"qplan.issue.create": "x"})
    async with session_factory() as s:
        _, ann = await person(qa, s)
        _, good = await make_token(qa, s, ann)
        for _ in range(3):
            with pytest.raises(InvalidToken):
                await qa.api_tokens.authenticate(s, "q_abcdefgh_guess", ctx=HOME)
        with pytest.raises(InvalidToken):  # still locked: a wrong token is refused
            await qa.api_tokens.authenticate(s, "q_abcdefgh_guess", ctx=HOME)
        await qa.api_tokens.authenticate(s, good, ctx=HOME)  # SEC-124: a valid token still works
        await qa.api_tokens.authenticate(
            s, good, ctx=RequestContext(ip="192.0.2.77")
        )  # others fine


# ---- never more than the owner ----


async def test_a_token_never_exceeds_its_owner(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, ann = await person(qa, s)
        await qa.rbac.assign(s, user.id, "member", W1)
        _, token = await make_token(qa, s, ann, scopes=["qplan.*"], bound_scope=W1)
        p = await qa.api_tokens.authenticate(s, token, ctx=HOME)
        assert await qa.rbac.can(s, p, "qplan.issue.create", W1)
        assert not await qa.rbac.can(
            s, p, "qplan.project.delete", W1
        )  # token allows it, owner does not
        await qa.rbac.assign(s, user.id, "admin", W1)
        assert await qa.rbac.can(s, p, "qplan.project.delete", W1)  # same token, owner gained it
        await qa.rbac.remove(s, user.id, "admin", W1)
        await qa.rbac.remove(s, user.id, "member", W1)
        assert not await qa.rbac.can(
            s, p, "qplan.issue.create", W1
        )  # owner downgraded: token follows
        assert not await qa.rbac.can(s, p, "qplan.issue.create", W2)  # and the binding holds


# ---- listing and revoking ----


async def test_list_and_revoke(qa, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, ann = await person(qa, s)
        _, bob = await person(qa, s, "bob@example.com")
        keep, _ = await make_token(qa, s, ann, name="keep")
        gone, _ = await make_token(qa, s, ann, name="gone")
        old, _ = await make_token(qa, s, ann, name="old", expires_in_days=1)
        await qa.api_tokens.revoke(s, ann, gone.id)
        await qa.api_tokens.revoke(s, ann, gone.id)  # twice is harmless
        clock.advance(days=2)
        assert [t.name for t in await qa.api_tokens.list(s, user.id)] == ["keep"]
        assert {t.name for t in await qa.api_tokens.list(s, user.id, include_inactive=True)} == {
            "keep",
            "gone",
            "old",
        }
        with pytest.raises(NotFound):  # Bob cannot see or revoke Ann's token
            await qa.api_tokens.revoke(s, bob, keep.id)
        with pytest.raises(NotFound):
            await qa.api_tokens.revoke(s, ann, uuid.uuid4())
        audit = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "api_token.revoked")))
            .scalars()
            .all()
        )
        assert len(audit) == 1 and old.id != gone.id


async def test_an_admin_with_the_permission_can_revoke_anyones_token(
    qa, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, ann = await person(qa, s)
        _, boss = await person(qa, s, "boss@example.com", is_admin=True)
        row, token = await make_token(qa, s, ann)
        await qa.api_tokens.revoke(s, boss, row.id)
        with pytest.raises(InvalidToken):
            await qa.api_tokens.authenticate(s, token, ctx=HOME)
        event = (
            await s.execute(select(AuditLog).where(AuditLog.event == "api_token.revoked"))
        ).scalar_one()
        assert event.actor_email == "boss@example.com"
        assert Actor("user", event.actor_id, event.actor_email).email == "boss@example.com"


# ---- one entry point ----


async def test_authenticate_accepts_both_kinds_of_bearer(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, ann = await person(qa, s)
        _, token = await make_token(qa, s, ann)
        login = await qa.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        assert (await qa.authenticate(s, token, ctx=HOME)).kind == "token"
        assert (await qa.authenticate(s, login.tokens.access_token, ctx=HOME)).kind == "user"
        with pytest.raises(InvalidToken):
            await qa.authenticate(s, "nonsense", ctx=HOME)
