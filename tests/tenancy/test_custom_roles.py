# SPDX-License-Identifier: Apache-2.0
import httpx
import pytest
from sqlalchemy import select

from http_helpers import PW, Factory, bearer, bootstrap, build, make_user, signed_in
from qauth import Scope
from qauth.errors import AuthError, Conflict, Forbidden, NotFound
from qauth.models import AuditLog, CustomRole, RoleAssignment

W1 = Scope("workspace", "w1")


@pytest.fixture
def qa(q):  # type: ignore[no-untyped-def]
    q.registry.register(
        "qplan", {"qplan.issue.create": "c", "qplan.issue.delete": "d", "qplan.project.delete": "p"}
    )
    q.registry.set_role("member", ["qplan.issue.create"])
    return q


async def person(q, s, email="ann@example.com", **kw):  # type: ignore[no-untyped-def]
    user = await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, **kw
    )
    login = await q.sessions.login(s, email=email, password=PW)
    return user, await q.sessions.authenticate(s, login.tokens.access_token)


async def test_a_custom_role_grants_what_it_lists(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal = await person(qa, s)
        await qa.rbac.create_role(
            s, "triager", ["qplan.issue.create", "qplan.issue.*"], description=" Triage "
        )
        roles = {r["name"]: r for r in await qa.rbac.list_roles(s)}
        assert roles["triager"]["builtin"] is False and roles["triager"]["description"] == "Triage"
        assert roles["member"]["builtin"] is True
        await qa.rbac.assign(s, user.id, "triager", W1)
        assert await qa.rbac.can(s, principal, "qplan.issue.delete", W1)
        assert not await qa.rbac.can(s, principal, "qplan.project.delete", W1)


async def test_a_cut_made_by_another_process_is_seen_by_permission_checks(  # type: ignore[no-untyped-def]
    qa, session_factory: Factory
) -> None:
    async with session_factory() as s:
        user, principal = await person(qa, s)
        await qa.rbac.create_role(s, "triager", ["qplan.issue.delete"])
        await qa.rbac.assign(s, user.id, "triager", W1)
        assert await qa.rbac.can(s, principal, "qplan.issue.delete", W1)
        row = await s.get(CustomRole, "triager")  # another process cuts the permission
        row.permissions = []
        await s.commit()
        assert await qa.rbac.can(s, principal, "qplan.issue.delete", W1)  # inside the interval
        qa.rbac._custom_loaded = float("-inf")  # the interval has passed
        assert not await qa.rbac.can(s, principal, "qplan.issue.delete", W1)


async def test_creation_rules(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await qa.rbac.create_role(s, "triager", [])
        with pytest.raises(Conflict) as err:
            await qa.rbac.create_role(s, "triager", [])
        assert err.value.code == "role_exists"
        with pytest.raises(Conflict):
            await qa.rbac.create_role(s, "member", [])  # a name used in code
        for bad in ("", "Triager", "has space", "x" * 65, "1abc"):
            with pytest.raises(AuthError) as err2:
                await qa.rbac.create_role(s, bad, [])
            assert err2.value.code == "invalid_role_name"
        for perms in (["qplan.nope.nope"], ["bad pattern.*"], ["qplan.*.x.*"]):
            with pytest.raises(AuthError) as err3:
                await qa.rbac.create_role(s, "ok", perms)
            assert err3.value.code == "invalid_permission"


async def test_changes_apply_to_current_holders_immediately(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal = await person(qa, s)
        await qa.rbac.create_role(s, "triager", ["qplan.issue.create"])
        await qa.rbac.assign(s, user.id, "triager", W1)
        assert not await qa.rbac.can(s, principal, "qplan.issue.delete", W1)
        await qa.rbac.update_role(
            s, "triager", permissions=["qplan.issue.create", "qplan.issue.delete"]
        )
        assert await qa.rbac.can(s, principal, "qplan.issue.delete", W1)
        await qa.rbac.update_role(s, "triager", permissions=[])
        assert not await qa.rbac.can(s, principal, "qplan.issue.create", W1)


async def test_code_defined_roles_cannot_be_edited(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        for op in (
            qa.rbac.update_role(s, "member", permissions=[]),
            qa.rbac.delete_role(s, "member"),
        ):
            with pytest.raises(Forbidden) as err:
                await op
            assert err.value.code == "builtin_role"
        with pytest.raises(NotFound):
            await qa.rbac.update_role(s, "ghost", permissions=[])
        with pytest.raises(NotFound):
            await qa.rbac.delete_role(s, "ghost")


async def test_deleting_a_role_in_use_needs_force(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    seen = []
    qa.events.on("role.changed", lambda **kw: seen.append((kw["action"], kw["role"])))
    async with session_factory() as s:
        user, principal = await person(qa, s)
        await qa.rbac.create_role(s, "triager", ["qplan.issue.create"])
        await qa.rbac.assign(s, user.id, "triager", W1)
        with pytest.raises(Conflict) as err:
            await qa.rbac.delete_role(s, "triager")
        assert err.value.code == "role_in_use" and err.value.extra == {"holders": 1}
        assert await qa.rbac.delete_role(s, "triager", force=True) == 1
        assert (await s.execute(select(RoleAssignment))).scalars().all() == []
        assert not await qa.rbac.can(s, principal, "qplan.issue.create", W1)
        assert not qa.registry.has_role("triager")
        assert ("removed", "triager") in seen
        events = {r.event for r in (await s.execute(select(AuditLog))).scalars()}
        assert {"role.defined", "role.deleted"} <= events


async def test_nobody_can_put_more_into_a_role_than_they_hold(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    qa.registry.set_role("rolesmith", ["qauth.role.manage", "qplan.issue.create"])
    async with session_factory() as s:
        smith, smith_p = await person(qa, s, "smith@example.com")
        await qa.rbac.assign(s, smith.id, "rolesmith")
        await qa.rbac.create_role(s, "ok", ["qplan.issue.create"], granter=smith_p)
        with pytest.raises(Forbidden) as err:
            await qa.rbac.create_role(s, "too_much", ["qplan.issue.delete"], granter=smith_p)
        assert err.value.code == "cannot_grant_more_than_you_hold"
        with pytest.raises(Forbidden):
            await qa.rbac.create_role(s, "everything", ["*"], granter=smith_p)
        with pytest.raises(Forbidden):  # nor widen an existing one
            await qa.rbac.update_role(
                s, "ok", permissions=["qplan.issue.create", "qplan.project.delete"], granter=smith_p
            )
        await qa.rbac.update_role(
            s, "ok", permissions=[], granter=smith_p
        )  # narrowing is always fine
        _, boss = await person(qa, s, "boss@example.com", is_admin=True)
        await qa.rbac.create_role(s, "everything", ["*"], granter=boss)


async def test_another_process_sees_new_roles_after_a_short_delay(
    qa, make_qauth, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    other = make_qauth()
    other.registry.register("qplan", {"qplan.issue.create": "c"})
    async with session_factory() as s:
        user, _ = await person(qa, s)
        await other.rbac.load_custom_roles(s)  # the second process has loaded the (empty) role list
        await qa.rbac.create_role(s, "triager", ["qplan.issue.create"])
        assert not other.registry.has_role("triager")  # not yet
        monkeypatch.setattr("time.monotonic", lambda: 10**9)  # more than the refresh interval later
        await other.rbac.assign(s, user.id, "triager", W1)  # picks the role up before using it
        assert other.registry.has_role("triager")


async def test_invitations_can_carry_a_custom_role(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await qa.rbac.create_role(s, "triager", ["qplan.issue.create"])
        _, token = await qa.invitations.create(
            s, role="triager", scope_type="workspace", scope_id="w1"
        )
        user = await qa.accounts.register(s, token=token, email="new@example.com", password=PW)
        assert (await qa.rbac.list_assignments(s, user_id=user.id))[0].role == "triager"


async def test_role_admin_over_http(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    app, _ = build(q, session_factory)  # registers qplan.issue.create and qplan.issue.delete
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        await bootstrap(c)
        admin = await signed_in(c)
        await make_user(c, "plain@example.com", must_change_password=False)
        plain = await signed_in(c, "plain@example.com")
        assert (await c.get("/auth/admin/roles", headers=bearer(plain))).status_code == 403
        await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
        made = await c.post(
            "/auth/admin/roles",
            headers=bearer(admin),
            json={"name": "triager", "description": "d", "permissions": ["qplan.issue.*"]},
        )
        assert made.status_code == 201 and made.json() == {
            "name": "triager",
            "builtin": False,
            "description": "d",
            "permissions": ["qplan.issue.*"],
        }
        listed = {
            r["name"]: r["builtin"]
            for r in (await c.get("/auth/admin/roles", headers=bearer(admin))).json()
        }
        assert listed["triager"] is False and listed["owner"] is True
        patched = await c.patch(
            "/auth/admin/roles/triager",
            headers=bearer(admin),
            json={"permissions": ["qplan.issue.create"]},
        )
        assert patched.json()["permissions"] == ["qplan.issue.create"]
        assert (
            await c.post("/auth/admin/roles", headers=bearer(admin), json={"name": "triager"})
        ).status_code == 409
        assert (
            await c.post(
                "/auth/admin/roles",
                headers=bearer(admin),
                json={"name": "x", "permissions": ["nope.nope.nope"]},
            )
        ).json()["error"]["code"] == "invalid_permission"
        assert (
            await c.patch(
                "/auth/admin/roles/owner", headers=bearer(admin), json={"description": "x"}
            )
        ).status_code == 403
        assert (
            await c.delete("/auth/admin/roles/triager", headers=bearer(admin))
        ).status_code == 204
        page = await c.get("/auth/admin/roles/assignments?limit=1", headers=bearer(admin))
        assert page.status_code == 200 and len(page.json()) <= 1
        # a role named like a route is refused, so it can never become undeletable
        reserved = await c.post(
            "/auth/admin/roles", headers=bearer(admin), json={"name": "assignments"}
        )
        assert reserved.json()["error"]["code"] == "invalid_role_name"
        assert (
            await c.delete("/auth/admin/roles/triager", headers=bearer(admin))
        ).status_code == 404


async def test_forcing_a_role_away_needs_holding_what_it_gives(
    qa, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        holder, _ = await person(qa, s)
        _, clerk = await person(qa, s, email="clerk@example.com")  # holds nothing
        await qa.rbac.create_role(s, "triager", ["qplan.issue.create"])
        await qa.rbac.assign(s, holder.id, "triager", W1)
        with pytest.raises(Forbidden):
            await qa.rbac.delete_role(s, "triager", force=True, granter=clerk)
        assert qa.registry.has_role("triager")
        assert await qa.rbac.delete_role(s, "triager", force=True) == 1  # the library caller


async def test_a_pool_member_gets_no_instance_role(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    import uuid

    async with session_factory() as s:
        user, _ = await person(qa, s)
        user.realm_id = uuid.uuid4()
        await s.flush()
        with pytest.raises(NotFound):
            await qa.rbac.assign(s, user.id, "member", W1)


async def test_stripping_a_permission_needs_holding_it(qa, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, granter = await person(qa, s)
        await qa.rbac.create_role(s, "triager", ["qplan.issue.create", "qplan.issue.delete"])
        with pytest.raises(Forbidden):
            await qa.rbac.update_role(
                s, "triager", permissions=["qplan.issue.create"], granter=granter
            )
