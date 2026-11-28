# SPDX-License-Identifier: Apache-2.0
import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from http_helpers import PW, bearer, bootstrap, build, login, make_user, signed_in
from qauth import Scope
from qauth.audit import Actor, AuditWriter
from qauth.config import RequestContext
from qauth.errors import AuthError, Conflict
from qauth.models import AuditLog

Factory = async_sessionmaker[AsyncSession]
HOME = RequestContext(ip="198.51.100.1")


@pytest.fixture
async def web(q, session_factory: Factory):  # type: ignore[no-untyped-def]
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.kit, c.q, c.factory = kit, q, session_factory  # type: ignore[attr-defined]
        yield c


async def step_up(web, token) -> None:  # type: ignore[no-untyped-def]
    r = await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    assert r.status_code == 200, r.text


async def staff(web, email, role):  # type: ignore[no-untyped-def]
    """A non-admin account holding `role` at the instance, signed in. Returns (user, token)."""
    user = await make_user(web, email, must_change_password=False)
    async with web.factory() as session:
        await web.q.rbac.assign(session, user.id, role)
    return user, await signed_in(web, email)


# ---- library: last-admin protection, search, profile ----


async def test_two_admins_removing_each_other_at_once_leave_one(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    import asyncio

    from sqlalchemy import func, select

    from qauth.models import User

    async with session_factory() as probe:
        if probe.bind.dialect.name == "sqlite":  # type: ignore[union-attr]
            pytest.skip("needs real Postgres: the SQLite test engine shares one connection")
        a = await q.accounts.create_user(probe, email="a@example.com", password=PW, is_admin=True)
        b = await q.accounts.create_user(probe, email="b@example.com", password=PW, is_admin=True)

    async def demote(target):  # type: ignore[no-untyped-def]
        async with session_factory() as s:
            await q.accounts.set_admin(s, target.id, False)

    results = await asyncio.gather(demote(a), demote(b), return_exceptions=True)
    assert sum(isinstance(r, Conflict) for r in results) == 1
    async with session_factory() as s:
        left = select(func.count()).select_from(User).where(User.is_admin.is_(True))
        assert (await s.execute(left)).scalar_one() == 1


async def test_the_last_active_admin_cannot_be_disabled_or_demoted(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        a = await q.accounts.create_user(s, email="a@example.com", password=PW, is_admin=True)
        b = await q.accounts.create_user(s, email="b@example.com", password=PW, is_admin=True)
        await q.accounts.disable_user(s, b.id)  # a stays: allowed
        with pytest.raises(Conflict) as err:
            await q.accounts.disable_user(s, a.id)
        assert err.value.code == "last_admin"
        with pytest.raises(Conflict):
            await q.accounts.set_admin(s, a.id, False)
        await q.accounts.enable_user(s, b.id)
        await q.accounts.set_admin(s, a.id, False)  # b is active now
        with pytest.raises(Conflict):
            await q.accounts.set_admin(s, b.id, False)


async def test_promoting_starts_the_mfa_grace_period(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await q.accounts.create_user(s, email="a@example.com", password=PW)
        assert user.mfa_grace_until is None
        await q.accounts.set_admin(s, user.id, True, actor=Actor("system", "cli"))
        assert user.is_admin and user.mfa_grace_until is not None
        events = [r.event for r in (await s.execute(select(AuditLog))).scalars()]
        assert "user.admin_changed" in events


async def test_list_users_search_filter_and_paging(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        for i, name in enumerate(["Ann Lee", "Bob 100%", "Cara_Dee", "Dan Lee"]):
            clock.advance(minutes=1)
            await q.accounts.create_user(
                s, email=f"u{i}@example.com", password=PW, display_name=name
            )
        off = await q.accounts.get_by_email(s, "u3@example.com")
        await q.accounts.disable_user(s, off.id)
        rows, total = await q.accounts.list_users(s)
        assert total == 4 and rows[0].email == "u3@example.com"  # newest first
        assert [u.email for u in (await q.accounts.list_users(s, search="lee"))[0]] == [
            "u3@example.com",
            "u0@example.com",
        ]
        assert (await q.accounts.list_users(s, search="100%"))[
            1
        ] == 1  # % is literal, not a wildcard
        assert (await q.accounts.list_users(s, search="_"))[1] == 1
        assert (await q.accounts.list_users(s, status="disabled"))[1] == 1
        page, total = await q.accounts.list_users(s, limit=2, offset=2)
        assert len(page) == 2 and total == 4


async def test_history_is_only_about_one_person(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        ann = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        bob = await q.accounts.create_user(
            s, email="bob@example.com", password=PW, must_change_password=False
        )
        await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        await q.sessions.login(s, email="bob@example.com", password=PW, ctx=HOME)
        with pytest.raises(AuthError):
            await q.sessions.login(
                s, email="ann@example.com", password="wrong wrong wrong", ctx=HOME
            )
        rows = await q.audit.history_for_user(s, ann.id)
        assert [r.event for r in rows] == ["auth.sign_in_failed", "auth.sign_in"]
        assert all(r.actor_id == str(ann.id) or r.target_id == str(ann.id) for r in rows)
        assert {r.event for r in await q.audit.history_for_user(s, bob.id)} == {"auth.sign_in"}
        assert isinstance(q.audit, AuditWriter)


# ---- HTTP: permissions ----


async def test_user_management_needs_the_permission(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    _, plain = await _plain(web)
    assert (await web.get("/auth/admin/users", headers=bearer(plain))).status_code == 403
    assert (await web.get("/auth/admin/users")).status_code == 401
    admin = await signed_in(web)
    page = (await web.get("/auth/admin/users", headers=bearer(admin))).json()
    assert page["total"] == 2 and {u["email"] for u in page["items"]} == {
        "root@example.com",
        "plain@example.com",
    }
    assert "password_hash" not in str(page)


async def _plain(web):  # type: ignore[no-untyped-def]
    user = await make_user(web, "plain@example.com", must_change_password=False)
    return user, await signed_in(web, "plain@example.com")


async def test_search_and_validation_on_the_list(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    await _plain(web)
    admin = await signed_in(web)
    found = (await web.get("/auth/admin/users?search=plain", headers=bearer(admin))).json()
    assert found["total"] == 1
    assert (
        await web.get("/auth/admin/users?status=bogus", headers=bearer(admin))
    ).status_code == 422
    assert (await web.get("/auth/admin/users?limit=9999", headers=bearer(admin))).status_code == 422


async def test_disable_enable_and_force_signout(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    user, plain = await _plain(web)
    admin = await signed_in(web)
    await step_up(web, admin)  # SEC-146
    out = await web.post(f"/auth/admin/users/{user.id}/force-signout", headers=bearer(admin))
    assert out.status_code == 204
    assert (await web.get("/auth/me", headers=bearer(plain))).status_code == 401
    again = await signed_in(web, "plain@example.com")
    assert (
        await web.post(f"/auth/admin/users/{user.id}/disable", headers=bearer(admin))
    ).status_code == 204
    assert (await web.get("/auth/me", headers=bearer(again))).status_code == 401
    assert (await login(web, "plain@example.com")).status_code == 401
    assert (
        await web.post(f"/auth/admin/users/{user.id}/enable", headers=bearer(admin))
    ).status_code == 204
    assert (await login(web, "plain@example.com")).status_code == 200


async def test_enabling_a_person_needs_a_fresh_step_up(web) -> None:  # type: ignore[no-untyped-def]
    """SEC-146: enable is as weighty as disable."""
    await bootstrap(web)
    user, _ = await _plain(web)
    admin = await signed_in(web)
    async with web.factory() as s:
        await web.q.accounts.disable_user(s, user.id)
    r = await web.post(f"/auth/admin/users/{user.id}/enable", headers=bearer(admin))
    assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
    await step_up(web, admin)
    assert (
        await web.post(f"/auth/admin/users/{user.id}/enable", headers=bearer(admin))
    ).status_code == 204


async def test_disable_force_signout_and_bulk_exports_need_a_fresh_step_up(web) -> None:  # type: ignore[no-untyped-def]
    """SEC-146 and SEC-147."""
    await bootstrap(web)
    user, _ = await _plain(web)
    admin = await signed_in(web)
    for method, path in (
        ("post", f"/auth/admin/users/{user.id}/disable"),
        ("post", f"/auth/admin/users/{user.id}/force-signout"),
        ("get", "/auth/admin/audit/export"),
        ("get", "/auth/admin/reports/export?kind=events"),
    ):
        r = await getattr(web, method)(path, headers=bearer(admin))
        assert r.status_code == 403, path
    await step_up(web, admin)
    assert (await web.get("/auth/admin/audit/export", headers=bearer(admin))).status_code == 200


async def test_admins_cannot_modify_themselves_through_these_endpoints(web) -> None:  # type: ignore[no-untyped-def]
    me = await bootstrap(web)
    admin = await signed_in(web)
    await step_up(web, admin)
    for path in ("disable", "force-signout"):
        r = await web.post(f"/auth/admin/users/{me['id']}/{path}", headers=bearer(admin))
        assert r.status_code == 409 and r.json()["error"]["code"] == "cannot_modify_self"


async def test_only_instance_admins_may_manage_instance_admins(web) -> None:  # type: ignore[no-untyped-def]
    me = await bootstrap(web)
    web.q.registry.set_role("userdesk", ["qauth.user.manage"])
    _, desk = await staff(web, "desk@example.com", "userdesk")
    await step_up(web, desk)
    for action in ("disable", "force-signout"):
        r = await web.post(f"/auth/admin/users/{me['id']}/{action}", headers=bearer(desk))
        assert r.status_code == 403 and r.json()["error"]["code"] == "cannot_manage_admin"
    plain, _ = await _plain(web)
    assert (
        await web.post(f"/auth/admin/users/{plain.id}/force-signout", headers=bearer(desk))
    ).status_code == 204
    r = await web.post(
        "/auth/admin/users",
        headers=bearer(desk),
        json={"email": "x@example.com", "password": PW, "is_admin": True},
    )
    assert r.status_code == 403  # no step-up yet
    await step_up(web, desk)
    r = await web.post(
        "/auth/admin/users",
        headers=bearer(desk),
        json={"email": "x@example.com", "password": PW, "is_admin": True},
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "cannot_manage_admin"


async def test_a_user_manager_cannot_take_over_a_stronger_login(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    web.q.registry.set_role("userdesk", ["qauth.user.manage"])
    web.q.registry.set_role("lead", ["qauth.user.manage", "qauth.audit.read"])
    _, desk = await staff(web, "desk@example.com", "userdesk")
    boss, _ = await staff(web, "boss@example.com", "lead")
    plain, _ = await _plain(web)
    await step_up(web, desk)
    for path in ("reset-mfa", "temporary-password", "reset-link"):
        r = await web.post(f"/auth/admin/users/{boss.id}/{path}", headers=bearer(desk))
        assert r.status_code == 403 and r.json()["error"]["code"] == "cannot_manage_admin", path
    for path in ("reset-mfa", "temporary-password", "reset-link"):  # someone with no roles: fine
        r = await web.post(f"/auth/admin/users/{plain.id}/{path}", headers=bearer(desk))
        assert r.status_code in (200, 204), path
    # a peer holding exactly the same role is allowed (nothing is gained)
    peer, _ = await staff(web, "peer@example.com", "userdesk")
    assert (
        await web.post(f"/auth/admin/users/{peer.id}/reset-mfa", headers=bearer(desk))
    ).status_code == 204


async def test_role_changes_need_a_fresh_step_up(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    target, _ = await _plain(web)
    admin = await signed_in(web)
    body = {"user_id": str(target.id), "role": "owner", "scope_type": "instance", "scope_id": ""}
    calls = [
        ("POST", "/auth/admin/roles/assignments", body),
        ("DELETE", "/auth/admin/roles/assignments", body),
        ("POST", "/auth/admin/roles", {"name": "triager", "permissions": ["qplan.issue.create"]}),
        ("PATCH", "/auth/admin/roles/triager", {"description": "x"}),
        ("DELETE", "/auth/admin/roles/triager", None),
    ]
    for method, path, payload in calls:
        r = await web.request(method, path, headers=bearer(admin), json=payload)
        assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required", path
    await step_up(web, admin)
    assert (
        await web.post("/auth/admin/roles/assignments", headers=bearer(admin), json=body)
    ).status_code == 201


async def test_dangerous_actions_need_a_fresh_step_up(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    user, _ = await _plain(web)
    admin = await signed_in(web)
    for path in ("reset-mfa", "temporary-password", "verify-email"):
        r = await web.post(f"/auth/admin/users/{user.id}/{path}", headers=bearer(admin))
        assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
    await step_up(web, admin)
    assert (
        await web.post(f"/auth/admin/users/{user.id}/reset-mfa", headers=bearer(admin))
    ).status_code == 204
    temp = await web.post(f"/auth/admin/users/{user.id}/temporary-password", headers=bearer(admin))
    assert temp.status_code == 200
    password = temp.json()["temporary_password"]
    result = await login(web, "plain@example.com", password)
    assert result.status_code == 200 and result.json()["must_change_password"] is True
    async with web.factory() as s:
        dump = " ".join(str(r.details) for r in (await s.execute(select(AuditLog))).scalars())
    assert password not in dump


async def test_create_edit_and_promote_users(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    made = await web.post(
        "/auth/admin/users",
        headers=bearer(admin),
        json={"email": "new@example.com", "password": PW, "display_name": "New"},
    )
    assert made.status_code == 201 and made.json()["must_change_password"] is True
    uid = made.json()["id"]
    renamed = await web.patch(
        f"/auth/admin/users/{uid}", headers=bearer(admin), json={"display_name": "  Newer  "}
    )
    assert renamed.json()["display_name"] == "Newer"
    promote = await web.patch(
        f"/auth/admin/users/{uid}", headers=bearer(admin), json={"is_admin": True}
    )
    assert promote.status_code == 403 and promote.json()["error"]["code"] == "step_up_required"
    await step_up(web, admin)
    promoted = await web.patch(
        f"/auth/admin/users/{uid}", headers=bearer(admin), json={"is_admin": True}
    )
    assert promoted.status_code == 200 and promoted.json()["is_admin"] is True
    assert (
        await web.post(
            "/auth/admin/users",
            headers=bearer(admin),
            json={"email": "new@example.com", "password": PW},
        )
    ).status_code == 409
    assert (await web.get(f"/auth/admin/users/{uid}", headers=bearer(admin))).json()[
        "email"
    ] == "new@example.com"


# ---- HTTP: role assignments ----


async def test_role_assignment_api_and_no_escalation(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    target = await make_user(web, "target@example.com", must_change_password=False)
    web.q.registry.set_role("rolekeeper", ["qauth.role.manage", "qplan.issue.create"])
    _, keeper = await staff(web, "keeper@example.com", "rolekeeper")
    body = {
        "user_id": str(target.id),
        "role": "member",
        "scope_type": "workspace",
        "scope_id": "w1",
    }
    await step_up(web, keeper)
    ok = await web.post("/auth/admin/roles/assignments", headers=bearer(keeper), json=body)
    assert ok.status_code == 201
    too_much = await web.post(
        "/auth/admin/roles/assignments", headers=bearer(keeper), json={**body, "role": "owner"}
    )
    assert (
        too_much.status_code == 403
        and too_much.json()["error"]["code"] == "cannot_grant_more_than_you_hold"
    )
    listed = (
        await web.get(f"/auth/admin/roles/assignments?user_id={target.id}", headers=bearer(keeper))
    ).json()
    assert listed == [
        {"user_id": str(target.id), "role": "member", "scope_type": "workspace", "scope_id": "w1"}
    ]
    removed = await web.request(
        "DELETE", "/auth/admin/roles/assignments", headers=bearer(keeper), json=body
    )
    assert removed.status_code == 204
    assert (
        await web.get(f"/auth/admin/roles/assignments?user_id={target.id}", headers=bearer(keeper))
    ).json() == []


# ---- HTTP: audit ----


async def test_audit_rejects_scope_id_without_scope_type_and_reserved_role_name(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    r = await web.get("/auth/admin/audit?scope_id=w1", headers=bearer(admin))
    assert r.status_code == 422
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    r = await web.post(
        "/auth/admin/roles",
        json={"name": "assignments", "permissions": ["qauth.audit.read"]},
        headers=bearer(admin),
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_role_name"


async def test_audit_is_filterable_pageable_and_permissioned(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    _, plain = await _plain(web)
    admin = await signed_in(web)
    assert (await web.get("/auth/admin/audit", headers=bearer(plain))).status_code == 403
    page = (await web.get("/auth/admin/audit?limit=2", headers=bearer(admin))).json()
    assert len(page["items"]) == 2 and page["next_before_id"] == page["items"][-1]["id"]
    older = (
        await web.get(
            f"/auth/admin/audit?limit=2&before_id={page['next_before_id']}", headers=bearer(admin)
        )
    ).json()
    assert {r["id"] for r in page["items"]}.isdisjoint({r["id"] for r in older["items"]})
    only = (await web.get("/auth/admin/audit?event=auth.sign_in", headers=bearer(admin))).json()
    assert only["items"] and {r["event"] for r in only["items"]} == {"auth.sign_in"}
    assert (
        await web.get("/auth/admin/audit?outcome=bogus", headers=bearer(admin))
    ).status_code == 422


async def test_audit_at_a_scope_shows_only_that_scope(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    web.q.registry.set_role("w1auditor", ["qauth.audit.read"])
    user = await make_user(web, "aud@example.com", must_change_password=False)
    async with web.factory() as s:
        await web.q.rbac.assign(s, user.id, "w1auditor", Scope("workspace", "w1"))
        web.q.audit.write(s, "doc.edit", scope_type="workspace", scope_id="w1", target_id="in-w1")
        web.q.audit.write(s, "doc.edit", scope_type="workspace", scope_id="w2", target_id="in-w2")
        await s.commit()
    token = await signed_in(web, "aud@example.com")
    assert (
        await web.get("/auth/admin/audit", headers=bearer(token))
    ).status_code == 403  # not instance-wide
    assert (
        await web.get("/auth/admin/audit?scope_type=workspace&scope_id=w2", headers=bearer(token))
    ).status_code == 403
    mine = (
        await web.get("/auth/admin/audit?scope_type=workspace&scope_id=w1", headers=bearer(token))
    ).json()
    assert {r["scope_id"] for r in mine["items"]} == {"w1"}  # only this scope's rows
    assert "in-w2" not in str(mine) and "in-w1" in str(mine)  # w2's rows never leak
    admin = await signed_in(web)
    both = (await web.get("/auth/admin/audit?event=doc.edit", headers=bearer(admin))).json()
    assert len(both["items"]) == 2


async def test_audit_export_csv_and_json(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    async with web.factory() as s:
        web.q.audit.write(
            s,
            "doc.edit",
            target_id='=HYPERLINK("http://evil")',
            details={"note": "+cmd|' /C calc'!A0"},
        )
        await s.commit()
    await step_up(web, admin)  # SEC-147
    csv_response = await web.get("/auth/admin/audit/export?format=csv", headers=bearer(admin))
    assert csv_response.status_code == 200 and csv_response.headers["content-type"].startswith(
        "text/csv"
    )
    assert "attachment" in csv_response.headers["content-disposition"]
    lines = csv_response.text.splitlines()
    assert lines[0].startswith("id,occurred_at,event")
    assert (
        "'=HYPERLINK" in csv_response.text and ",=HYPERLINK" not in csv_response.text
    )  # formulas are defused
    js = await web.get("/auth/admin/audit/export?format=json&event=doc.edit", headers=bearer(admin))
    assert js.json()["items"][0]["event"] == "doc.edit"
    assert (
        await web.get("/auth/admin/audit/export?format=xml", headers=bearer(admin))
    ).status_code == 422


async def test_my_history_shows_only_my_own_events(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    _, plain = await _plain(web)
    await login(web, "plain@example.com", "wrong wrong wrong")
    admin = await signed_in(web)
    mine = (await web.get("/auth/me/history", headers=bearer(plain))).json()
    assert [r["event"] for r in mine["items"]] == ["auth.sign_in_failed", "auth.sign_in"]
    assert set(mine["items"][0]) == {
        "id",
        "occurred_at",
        "event",
        "outcome",
        "ip",
        "user_agent",
    }  # no internals
    theirs = (await web.get("/auth/me/history", headers=bearer(admin))).json()
    assert all(r["event"] in {"auth.sign_in", "auth.step_up"} for r in theirs["items"])
    assert (await web.get("/auth/me/history")).status_code == 401


# ---- what the admin screens rely on ----


async def test_me_and_config_carry_what_the_screens_need(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    me = (await web.get("/auth/me", headers=bearer(token))).json()
    assert me["user"]["email_verified"] is False
    await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    config = (await web.get("/auth/config")).json()
    assert (
        config["impersonation"] is False and config["oidc_provider"] is False
    )  # both off by default


async def test_the_role_editor_can_list_every_registered_permission(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    web.q.registry.register(
        "shop", {"shop.order.read": "Read orders", "shop.order.refund": "Refund orders"}
    )
    admin = await signed_in(web)
    listed = (await web.get("/auth/admin/permissions", headers=bearer(admin))).json()
    assert listed["shop.order.refund"] == "Refund orders" and "qauth.user.manage" in listed
    await make_user(web, "plain@example.com", must_change_password=False)
    plain = await signed_in(web, "plain@example.com")
    assert (await web.get("/auth/admin/permissions", headers=bearer(plain))).status_code == 403
    assert (await web.get("/auth/admin/permissions")).status_code == 401


async def test_force_deleting_a_role_needs_step_up_and_holding_what_it_gives(
    web, q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    user, _ = await _plain(web)
    async with session_factory() as s:
        await q.rbac.create_role(s, "triager", ["qplan.issue.create"])
        await q.rbac.assign(s, user.id, "triager", Scope("workspace", "w1"))
    r = await web.delete("/auth/admin/roles/triager?force=true", headers=bearer(admin))
    assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
    await step_up(web, admin)
    r = await web.delete("/auth/admin/roles/triager?force=true", headers=bearer(admin))
    assert r.status_code == 204


async def test_a_pool_member_cannot_be_made_an_instance_admin(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    import uuid

    from qauth.errors import NotFound

    async with session_factory() as s:
        user = await q.accounts.create_user(s, email="pool@example.com", password=PW)
        user.realm_id = uuid.uuid4()
        await s.flush()
        with pytest.raises(NotFound):
            await q.accounts.set_admin(s, user.id, True)


async def test_a_users_projects_are_listed_for_managers_only(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    ann, plain = await _plain(web)
    assert (
        await web.get(f"/auth/admin/users/{ann.id}/projects", headers=bearer(plain))
    ).status_code == 403
    r = await web.get(f"/auth/admin/users/{ann.id}/projects", headers=bearer(admin))
    assert r.status_code == 200 and r.json() == []  # no app belongs to the instance pool here
    missing = "00000000-0000-4000-8000-000000000000"
    assert (
        await web.get(f"/auth/admin/users/{missing}/projects", headers=bearer(admin))
    ).status_code == 404
