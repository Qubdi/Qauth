# SPDX-License-Identifier: Apache-2.0
import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import INSTANCE, Scope
from qauth.errors import AuthError, Forbidden, NotFound
from qauth.models import AuditLog
from qauth.principal import Principal
from qauth.tenancy.rbac import RegistryError

PW = "Correct-horse-battery-9"
Factory = async_sessionmaker[AsyncSession]
W1, W2 = Scope("workspace", "w1"), Scope("workspace", "w2")
P1 = Scope("project", "p1")


@pytest.fixture
def qa(q):  # type: ignore[no-untyped-def]
    """A Qauth with a small product registered."""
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
    q.registry.set_role("helper", ["qplan.issue.create", "qauth.role.manage"])
    return q


async def person(q, s, email, **kw):  # type: ignore[no-untyped-def]
    user = await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, **kw
    )
    result = await q.sessions.login(s, email=email, password=PW)
    principal = await q.sessions.authenticate(s, result.tokens.access_token)
    return user, principal


async def test_instance_admin_can_do_everything_known(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, admin = await person(qa, s, "root@example.com", is_admin=True)
        assert await qa.rbac.can(s, admin, "qplan.project.delete", W1)
        await qa.rbac.require(s, admin, "qauth.user.manage")
        with pytest.raises(RegistryError):  # a typo is an error, not a silent "no"
            await qa.rbac.can(s, admin, "qplan.isue.create", W1)


async def test_a_role_applies_only_in_its_scope(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal = await person(qa, s, "ann@example.com")
        assert not await qa.rbac.can(s, principal, "qplan.issue.create", W1)  # no role yet
        await qa.rbac.assign(s, user.id, "member", W1)
        assert await qa.rbac.can(s, principal, "qplan.issue.create", W1)
        assert not await qa.rbac.can(s, principal, "qplan.issue.create", W2)  # another workspace
        assert not await qa.rbac.can(s, principal, "qplan.issue.create", INSTANCE)
        assert not await qa.rbac.can(s, principal, "qplan.issue.delete", W1)  # member cannot delete


async def test_a_parent_scope_covers_its_children(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal = await person(qa, s, "ann@example.com")
        await qa.rbac.assign(s, user.id, "member", W1)
        assert await qa.rbac.can(s, principal, "qplan.issue.create", P1, parents=[W1])
        assert not await qa.rbac.can(s, principal, "qplan.issue.create", P1, parents=[W2])
        assert not await qa.rbac.can(s, principal, "qplan.issue.create", P1)  # parents not named


async def test_an_instance_role_applies_everywhere(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal = await person(qa, s, "ann@example.com")
        await qa.rbac.assign(s, user.id, "admin")  # instance scope by default
        for scope in (INSTANCE, W1, W2, P1):
            assert await qa.rbac.can(s, principal, "qplan.project.delete", scope)


async def test_roles_combine_and_products_can_extend_them(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal = await person(qa, s, "ann@example.com")
        await qa.rbac.assign(s, user.id, "member", W1)
        await qa.rbac.assign(s, user.id, "viewer", W1)
        assert not await qa.rbac.can(s, principal, "qplan.issue.delete", W1)
        qa.registry.set_role("viewer", ["qplan.issue.delete"])  # a product widens a shared role
        assert await qa.rbac.can(s, principal, "qplan.issue.delete", W1)
        assert await qa.rbac.effective_patterns(s, principal, W1) == frozenset(
            {"qplan.issue.create", "qplan.issue.delete"}
        )


async def test_role_changes_apply_on_the_next_request_without_signing_in_again(  # type: ignore[no-untyped-def]
    qa, session_factory: Factory
) -> None:
    seen = []
    qa.events.on(
        "role.changed", lambda **kw: seen.append((kw["action"], kw["role"], kw["scope_id"]))
    )
    async with session_factory() as s:
        user, principal = await person(qa, s, "ann@example.com")
        assert await qa.rbac.assign(s, user.id, "member", W1) is True
        assert await qa.rbac.can(s, principal, "qplan.issue.create", W1)
        assert await qa.rbac.remove(s, user.id, "member", W1) is True
        assert not await qa.rbac.can(s, principal, "qplan.issue.create", W1)  # same access token
    assert seen == [("assigned", "member", "w1"), ("removed", "member", "w1")]


async def test_assign_and_remove_are_idempotent_and_audited(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, _ = await person(qa, s, "ann@example.com")
        assert await qa.rbac.assign(s, user.id, "member", W1) is True
        assert await qa.rbac.assign(s, user.id, "member", W1) is False
        assert len(await qa.rbac.list_assignments(s, user_id=user.id)) == 1
        assert await qa.rbac.remove(s, user.id, "member", W2) is False
        assert await qa.rbac.remove(s, user.id, "member", W1) is True
        assert await qa.rbac.remove(s, user.id, "member", W1) is False
        events = [r.event for r in (await s.execute(select(AuditLog))).scalars()]
        assert events.count("role.assigned") == 1 and events.count("role.removed") == 1


async def test_assign_rejects_unknown_roles_and_users(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, _ = await person(qa, s, "ann@example.com")
        with pytest.raises(AuthError) as err:
            await qa.rbac.assign(s, user.id, "ghost", W1)
        assert err.value.code == "unknown_role"
        with pytest.raises(NotFound):
            await qa.rbac.assign(s, uuid.uuid4(), "member", W1)


async def test_nobody_can_grant_more_than_they_hold(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        helper, helper_p = await person(qa, s, "helper@example.com")
        target, _ = await person(qa, s, "target@example.com")
        _, boss = await person(qa, s, "boss@example.com", is_admin=True)
        await qa.rbac.assign(s, helper.id, "helper", W1)
        # helper holds qplan.issue.create and qauth.role.manage in W1
        assert await qa.rbac.assign(s, target.id, "member", W1, granter=helper_p)  # a subset: fine
        with pytest.raises(Forbidden) as err:
            await qa.rbac.assign(s, target.id, "admin", W1, granter=helper_p)  # qplan.* is more
        assert err.value.code == "cannot_grant_more_than_you_hold"
        with pytest.raises(Forbidden):
            await qa.rbac.assign(s, target.id, "owner", W1, granter=helper_p)  # everything
        with pytest.raises(Forbidden):  # a role they hold only in W1 cannot be handed out in W2
            await qa.rbac.assign(s, target.id, "member", W2, granter=helper_p)
        assert await qa.rbac.assign(s, target.id, "owner", W2, granter=boss)  # instance admins can


async def test_restricted_principals_are_denied_until_they_enroll(
    qa, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal = await person(qa, s, "ann@example.com")
        await qa.rbac.assign(s, user.id, "member", W1)
        restricted = Principal(**{**principal.__dict__, "restricted": True})
        assert not await qa.rbac.can(s, restricted, "qplan.issue.create", W1)
        with pytest.raises(Forbidden) as err:
            await qa.rbac.require(s, restricted, "qplan.issue.create", W1)
        assert err.value.code == "mfa_enrollment_required"
        assert await qa.rbac.can(s, restricted, "qplan.issue.create", W1, allow_restricted=True)


async def test_require_raises_forbidden(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal = await person(qa, s, "ann@example.com")
        with pytest.raises(Forbidden) as err:
            await qa.rbac.require(s, principal, "qplan.issue.create", W1)
        assert (err.value.code, err.value.status) == ("forbidden", 403)


async def test_api_token_principals_are_limited_by_scopes_and_binding(  # type: ignore[no-untyped-def]
    qa, session_factory: Factory
) -> None:
    async with session_factory() as s:
        user, owner = await person(qa, s, "ann@example.com")
        await qa.rbac.assign(s, user.id, "admin", W1)  # the owner may do everything in W1
        base = {"kind": "token", "user_id": user.id, "email": owner.email}
        narrow = Principal(**base, scopes=frozenset({"qplan.issue.create"}))
        wide = Principal(**base, scopes=frozenset({"qplan.*"}), bound_scope=("workspace", "w1"))
        assert await qa.rbac.can(s, narrow, "qplan.issue.create", W1)
        assert not await qa.rbac.can(s, narrow, "qplan.project.delete", W1)  # outside token scopes
        assert await qa.rbac.can(s, wide, "qplan.project.delete", W1)
        assert await qa.rbac.can(
            s, wide, "qplan.project.delete", P1, parents=[W1]
        )  # inside binding
        assert not await qa.rbac.can(s, wide, "qplan.project.delete", W2)  # outside the binding
        assert not await qa.rbac.can(
            s, Principal(**base), "qplan.issue.create", W1
        )  # no scopes at all
        elsewhere = Principal(**base, scopes=frozenset({"qplan.*"}))
        assert not await qa.rbac.can(
            s, elsewhere, "qplan.issue.create", W2
        )  # the owner has no role in W2


async def test_a_narrow_token_cannot_hand_out_more_than_its_scopes(  # type: ignore[no-untyped-def]
    qa, session_factory: Factory
) -> None:
    async with session_factory() as s:
        user, owner = await person(qa, s, "ann@example.com")
        base = {"kind": "token", "user_id": user.id, "email": owner.email, "is_admin": True}
        qa.registry.set_role("issuer", ["qplan.issue.create"])
        narrow = Principal(**base, scopes=frozenset({"qplan.issue.create"}))
        none = Principal(**base, scopes=None)
        signed_in = Principal(**{**base, "kind": "user"})
        assert await qa.rbac.may_grant(s, narrow, "issuer", W1)
        assert not await qa.rbac.may_grant(s, narrow, "admin", W1)  # owner's full rights not used
        assert not await qa.rbac.may_grant(s, none, "issuer", W1)
        assert await qa.rbac.may_grant(s, signed_in, "admin", W1)  # an admin signed in still may


async def test_assigning_a_required_role_starts_the_mfa_grace_period(  # type: ignore[no-untyped-def]
    qa, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        user, _ = await person(qa, s, "ann@example.com")
        assert user.mfa_grace_until is None
        await qa.rbac.assign(s, user.id, "owner", W1)
        assert user.mfa_grace_until == qa.clock() + __import__("datetime").timedelta(days=7)
        other, _ = await person(qa, s, "bob@example.com")
        await qa.rbac.assign(s, other.id, "member", W1)
        assert other.mfa_grace_until is None
