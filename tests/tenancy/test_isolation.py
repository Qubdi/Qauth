# SPDX-License-Identifier: Apache-2.0
"""Projects are independent: a person belongs only to the projects they were added to, holds roles
per project, and has their own authenticator (their own QR code) for each one."""

from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from sqlalchemy import select

from flows import (
    ISSUER_HOST,
    REDIRECT,
    authorize_params,
    code_at,
    get_code,
    project_admin,
    sign_in_here,
    token,
    verify_id_token,
)
from http_helpers import (
    PW,
    Factory,
    bearer,
    bootstrap,
    build,
    csrf,
    group_id,
    make_user,
    pool_user,
    signed_in,
)
from qauth.models import AuthSession, ProjectMember, ProjectMfa, RoleAssignment


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def project(idp, name):  # type: ignore[no-untyped-def]
    """A project with the default access: members only."""
    async with idp.factory() as s:
        made = await idp.q.oidc.create_client(
            s,
            name=name,
            redirect_uris=[REDIRECT],
            scopes=["openid", "email", "roles"],
            realm_id=await group_id(idp),  # the apps of a test share one pool of people
        )
    idp.last_client = made[0].client_id
    return made


async def go(idp, client, **kw):  # type: ignore[no-untyped-def]
    r = await idp.get("/auth/oidc/authorize", params=authorize_params(client.client_id, **kw))
    parts = urlsplit(r.headers["location"])
    return parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}


async def access(idp):  # type: ignore[no-untyped-def]
    return (await idp.post("/auth/refresh", headers=csrf(idp))).json()["access_token"]


async def user_of(idp, email="ann@example.com"):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        return await idp.q.accounts.get_by_email(s, email, await group_id(idp))


async def test_a_person_only_opens_the_projects_they_belong_to(idp) -> None:  # type: ignore[no-untyped-def]
    (shop, _), (docs, _) = await project(idp, "Shop"), await project(idp, "Docs")
    await sign_in_here(idp)
    user = await user_of(idp)
    for p in (shop, docs):  # nobody was added: both refuse
        path, query = await go(idp, p)
        assert path == "/callback" and query["error"] == "access_denied"
        assert query["error_description"] == "not_a_member"
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, shop.client_id, user.id)
    assert "code" in (await go(idp, shop))[1]
    assert (await go(idp, docs))[1]["error_description"] == "not_a_member"  # still no access here


async def test_a_project_can_be_opened_to_everyone_on_the_instance(idp) -> None:  # type: ignore[no-untyped-def]
    shop, _ = await project(idp, "Shop")
    await sign_in_here(idp)
    async with idp.factory() as s:
        view = await idp.q.projects.update(s, shop.client_id, access="everyone")
    assert view["access"] == "everyone" and "code" in (await go(idp, shop))[1]


async def test_tokens_carry_no_roles_and_the_administrator_flag_is_per_project(idp) -> None:  # type: ignore[no-untyped-def]
    (shop, secret1), (docs, secret2) = await project(idp, "Shop"), await project(idp, "Docs")
    await sign_in_here(idp)
    user = await user_of(idp)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, shop.client_id, user.id, administrator=True)
        await idp.q.projects.add_member(s, docs.client_id, user.id)  # just a member of Docs
    for p, secret in ((shop, secret1), (docs, secret2)):
        code = await get_code(idp, p.client_id)
        body = (await token(idp, p, secret, code)).json()
        assert "roles" not in verify_id_token(idp, body["id_token"], p.client_id)
    async with idp.factory() as s:
        assert (await s.get(ProjectMember, (user.id, shop.client_id))).is_admin is True
        assert (await s.get(ProjectMember, (user.id, docs.client_id))).is_admin is False
        assert (await s.execute(select(RoleAssignment))).first() is None  # nothing but a flag


async def test_an_invitation_to_a_project_adds_them_to_it_only(idp) -> None:  # type: ignore[no-untyped-def]
    (shop, _), (docs, _) = await project(idp, "Shop"), await project(idp, "Docs")
    async with idp.factory() as s:
        _, tok = await idp.q.invitations.create(s, project=shop.client_id)
    r = await idp.post(
        "/auth/register",
        json={
            "token": tok,
            "email": "new@example.com",
            "password": "A-long-unusual-passphrase-42!",
        },
    )
    assert r.status_code == 201, r.text
    user = await user_of(idp, "new@example.com")
    async with idp.factory() as s:
        members = (await s.execute(select(ProjectMember))).scalars().all()
        roles = (await s.execute(select(RoleAssignment))).scalars().all()
    assert [(m.user_id, m.client_id) for m in members] == [(user.id, shop.client_id)]
    assert roles == []  # no role: the app decides what the person may do
    await idp.post(
        "/auth/login",
        json={
            "email": "new@example.com",
            "password": "A-long-unusual-passphrase-42!",
            "client_id": shop.client_id,
        },
    )
    assert "code" in (await go(idp, shop))[1]
    assert (await go(idp, docs))[1]["error_description"] == "not_a_member"


async def enroll(idp, tok, client_id):  # type: ignore[no-untyped-def]
    await idp.post("/auth/step-up", headers=bearer(tok), json={"password": PW})  # SEC-114
    r = await idp.post(f"/auth/projects/{client_id}/mfa/enroll", headers=bearer(tok))
    assert r.status_code == 200, r.text
    body = r.json()
    r = await idp.post(
        f"/auth/projects/{client_id}/mfa/confirm",
        headers=bearer(tok),
        json={"code": code_at(body["secret"], idp.q.clock)},
    )
    assert r.status_code == 200, r.text
    return body, r.json()["recovery_codes"]


async def test_every_project_has_its_own_qr_code_and_its_own_codes(idp) -> None:  # type: ignore[no-untyped-def]
    (shop, _), (docs, _) = await project(idp, "Shop"), await project(idp, "Docs")
    await sign_in_here(idp)
    user = await user_of(idp)
    async with idp.factory() as s:
        for p in (shop, docs):
            await idp.q.projects.add_member(s, p.client_id, user.id)
    tok = await access(idp)
    one, codes1 = await enroll(idp, tok, shop.client_id)
    idp.q.clock.advance(seconds=60)
    two, codes2 = await enroll(idp, tok, docs.client_id)
    # different secrets, so different QR codes, and each entry is named after its project
    assert one["secret"] != two["secret"] and one["uri"] != two["uri"]
    assert "Shop" in one["uri"] and "Docs" in two["uri"]
    assert not set(codes1) & set(codes2)
    idp.q.clock.advance(seconds=60)
    # a code from Shop does not open Docs
    wrong = await idp.post(
        f"/auth/projects/{docs.client_id}/mfa/verify",
        headers=bearer(tok),
        json={"code": code_at(one["secret"], idp.q.clock)},
    )
    assert wrong.status_code == 401
    # a recovery code works once, for its own project only
    path = f"/auth/projects/{shop.client_id}/mfa/verify"
    assert (await idp.post(path, headers=bearer(tok), json={"code": codes1[0]})).status_code == 204
    assert (await idp.post(path, headers=bearer(tok), json={"code": codes1[0]})).status_code == 401
    other = f"/auth/projects/{docs.client_id}/mfa/verify"
    assert (await idp.post(other, headers=bearer(tok), json={"code": codes1[1]})).status_code == 401
    # the account's own two-step (for this instance's console) is a separate thing
    assert (await idp.get("/auth/me", headers=bearer(tok))).json()["user"]["mfa_enabled"] is False


async def test_someone_outside_a_project_cannot_even_start_its_authenticator(idp) -> None:  # type: ignore[no-untyped-def]
    shop, _ = await project(idp, "Shop")
    await sign_in_here(idp)
    tok = await access(idp)
    await idp.post(
        "/auth/step-up", headers=bearer(tok), json={"password": PW}
    )  # SEC-114: asked before membership
    for method, path in (
        ("get", f"/auth/projects/{shop.client_id}/mfa"),
        ("post", f"/auth/projects/{shop.client_id}/mfa/enroll"),
    ):
        r = await getattr(idp, method)(path, headers=bearer(tok))
        assert r.status_code == 404, (method, path)  # the project is not revealed to them
    assert (await idp.get("/auth/projects", headers=bearer(tok))).json() == []


async def test_leaving_a_project_removes_its_administrator_flag_and_its_authenticator(idp) -> None:  # type: ignore[no-untyped-def]
    (shop, _), (docs, _) = await project(idp, "Shop"), await project(idp, "Docs")
    await sign_in_here(idp)
    user = await user_of(idp)
    async with idp.factory() as s:
        for p in (shop, docs):
            await idp.q.projects.add_member(s, p.client_id, user.id, administrator=True)
    tok = await access(idp)
    await enroll(idp, tok, shop.client_id)
    await enroll(idp, tok, docs.client_id)
    async with idp.factory() as s:
        await idp.q.projects.remove_member(s, shop.client_id, user.id)
    async with idp.factory() as s:
        assert await s.get(ProjectMember, (user.id, shop.client_id)) is None
        assert await s.get(ProjectMember, (user.id, docs.client_id)) is not None  # untouched
        assert await s.get(ProjectMfa, (user.id, shop.client_id)) is None
        assert await s.get(ProjectMfa, (user.id, docs.client_id)) is not None  # untouched


async def test_administrators_manage_members_over_http(idp) -> None:  # type: ignore[no-untyped-def]
    """The manager is an administrator of the app's own pool: QAuth's administrators cannot do this."""
    await bootstrap(idp)
    await pool_user(idp, "ann@example.com", must_change_password=False)
    shop, _ = await project(idp, "Shop")
    _, admin = await project_admin(idp, shop)
    base = f"/auth/admin/projects/{shop.client_id}/members"
    await idp.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    r = await idp.post(
        base, headers=bearer(admin), json={"email": "ann@example.com", "administrator": True}
    )
    mine = {m["email"]: m for m in r.json()}
    assert r.status_code == 201 and mine["ann@example.com"]["administrator"] is True
    assert mine["ann@example.com"]["two_step"] is False
    listed = {m["email"] for m in (await idp.get(base, headers=bearer(admin))).json()}
    assert listed == {"ann@example.com", "dana@example.com"}
    paged = await idp.post(
        base + "?limit=1",
        headers=bearer(admin),
        json={"email": "ann@example.com", "administrator": True},
    )
    assert paged.status_code == 201 and len(paged.json()) == 1  # SRV-068: the page can be chosen
    unknown = await idp.post(base, headers=bearer(admin), json={"email": "no@example.com"})
    assert unknown.status_code == 201  # the same answer as for an address that has an account
    assert {m["email"] for m in unknown.json()} == listed  # and nothing was added
    ann = await user_of(idp)
    assert (await idp.get(f"/auth/admin/projects/{shop.client_id}", headers=bearer(admin))).json()[
        "members"
    ] == 2
    gone = await idp.delete(f"{base}/{ann.id}", headers=bearer(admin))
    assert gone.status_code == 204
    assert {m["email"] for m in (await idp.get(base, headers=bearer(admin))).json()} == {
        "dana@example.com"
    }


async def test_an_administrator_can_reset_a_lost_authenticator(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop, _ = await project(idp, "Shop")
    _, admin = await project_admin(idp, shop)
    ann = await pool_user(idp, "ann@example.com", must_change_password=False)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, shop.client_id, ann.id)
    await idp.post(
        "/auth/login",
        json={"email": "ann@example.com", "password": PW, "client_id": shop.client_id},
    )
    await enroll(idp, await access(idp), shop.client_id)
    members = (
        await idp.get(f"/auth/admin/projects/{shop.client_id}/members", headers=bearer(admin))
    ).json()
    assert {m["email"]: m["two_step"] for m in members}["ann@example.com"] is True
    await idp.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    async with idp.factory() as s:
        proven = [x.proofs for x in (await s.execute(select(AuthSession))).scalars()]
        assert any(shop.client_id in (p or []) for p in proven)
    r = await idp.delete(
        f"/auth/admin/projects/{shop.client_id}/members/{ann.id}/mfa", headers=bearer(admin)
    )
    async with idp.factory() as s:
        proven = [x.proofs for x in (await s.execute(select(AuthSession))).scalars()]
        assert shop.client_id not in [c for p in proven for c in (p or [])]  # the proof went too
    assert r.status_code == 204
    members = (
        await idp.get(f"/auth/admin/projects/{shop.client_id}/members", headers=bearer(admin))
    ).json()
    assert {m["email"]: m["two_step"] for m in members}["ann@example.com"] is False


async def test_only_settings_managers_see_or_change_members(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    await make_user(idp, "plain@example.com", must_change_password=False)
    plain = await signed_in(
        idp, "plain@example.com"
    )  # a QAuth person with no say over an app's people
    shop, _ = await project(idp, "Shop")
    base = f"/auth/admin/projects/{shop.client_id}/members"
    assert (await idp.get(base, headers=bearer(plain))).status_code == 403
    assert (
        await idp.post(base, headers=bearer(plain), json={"email": "x@example.com"})
    ).status_code == 403
    assert (await idp.get(base)).status_code == 401


async def test_deleting_a_project_removes_its_members_and_authenticators(idp) -> None:  # type: ignore[no-untyped-def]
    shop, _ = await project(idp, "Shop")
    await sign_in_here(idp)
    user = await user_of(idp)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, shop.client_id, user.id, administrator=True)
    await enroll(idp, await access(idp), shop.client_id)
    async with idp.factory() as s:
        await idp.q.oidc.delete_client(s, shop.client_id)
    async with idp.factory() as s:
        assert (await s.execute(select(ProjectMember))).first() is None
        assert (await s.execute(select(ProjectMfa))).first() is None


# ---- inside one project: its own administrators ----


async def test_a_project_administrator_manages_that_project_and_no_other(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    (shop, _), (docs, _) = await project(idp, "Shop"), await project(idp, "Docs")
    await pool_user(idp, "ann@example.com", must_change_password=False)
    _, dana = await project_admin(idp, shop)
    await idp.post("/auth/step-up", headers=bearer(dana), json={"password": PW})
    mine, theirs = (
        f"/auth/admin/projects/{shop.client_id}",
        f"/auth/admin/projects/{docs.client_id}",
    )
    # everything on their own project works
    assert (await idp.get(mine, headers=bearer(dana))).status_code == 200
    # SEC-171: the group's own choices (shared with Docs) are not for one app's administrator;
    # what this app adds for itself is
    refused = await idp.patch(mine, headers=bearer(dana), json={"mfa": "required"})
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "group_admin_required"
    assert (
        await idp.patch(mine, headers=bearer(dana), json={"extra_mfa": True})
    ).status_code == 200
    added = await idp.post(
        f"{mine}/members", headers=bearer(dana), json={"email": "ann@example.com"}
    )
    assert added.status_code == 201 and {m["email"] for m in added.json()} == {
        "ann@example.com",
        "dana@example.com",
    }
    inv = await idp.post(f"{mine}/invitations", headers=bearer(dana), json={})
    assert inv.status_code == 201 and inv.json()["token"]
    assert len((await idp.get(f"{mine}/invitations", headers=bearer(dana))).json()) == 1
    assert (await idp.get(f"{mine}/reports?days=7", headers=bearer(dana))).json()["members"] == 2
    assert (await idp.get(f"{mine}/audit", headers=bearer(dana))).status_code == 200
    # nothing on another project, nor on the instance
    for method, path in (
        ("get", theirs),
        ("get", f"{theirs}/members"),
        ("get", f"{theirs}/reports"),
        ("get", f"{theirs}/audit"),
        ("get", f"{theirs}/invitations"),
    ):
        assert (await getattr(idp, method)(path, headers=bearer(dana))).status_code == 403, path
    assert (await idp.patch(theirs, headers=bearer(dana), json={"mfa": "off"})).status_code == 403
    assert (
        await idp.post(f"{theirs}/members", headers=bearer(dana), json={"email": "ann@example.com"})
    ).status_code == 403
    for path in (
        "/auth/admin/users",
        "/auth/admin/signup",
        "/auth/admin/reports",
        "/auth/admin/oidc-clients",
        "/auth/admin/audit",
    ):
        assert (await idp.get(path, headers=bearer(dana))).status_code == 403, path


async def test_an_administrator_makes_and_unmakes_administrators_of_that_app_only(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    (shop, _), (docs, _) = await project(idp, "Shop"), await project(idp, "Docs")
    ann = await pool_user(idp, "ann@example.com", must_change_password=False)
    _, dana = await project_admin(idp, shop)
    await idp.post("/auth/step-up", headers=bearer(dana), json={"password": PW})
    base = f"/auth/admin/projects/{shop.client_id}"
    await idp.post(f"{base}/members", headers=bearer(dana), json={"email": "ann@example.com"})
    r = await idp.put(
        f"{base}/members/{ann.id}/administrator", headers=bearer(dana), json={"administrator": True}
    )
    assert r.status_code == 200 and {m["email"]: m["administrator"] for m in r.json()} == {
        "ann@example.com": True,
        "dana@example.com": True,
    }
    r = await idp.put(
        f"{base}/members/{ann.id}/administrator",
        headers=bearer(dana),
        json={"administrator": False},
    )
    assert {m["email"]: m["administrator"] for m in r.json()}["ann@example.com"] is False
    open_link = await idp.post(
        f"{base}/invitations", headers=bearer(dana), json={"administrator": True}
    )
    assert open_link.status_code == 422  # an administrator's link names one person
    inv = await idp.post(
        f"{base}/invitations",
        headers=bearer(dana),
        json={"administrator": True, "email": "new@example.com", "max_uses": 1},
    )
    assert inv.status_code == 201 and inv.json()["administrator"] is True
    # not in an app they do not administer
    other = f"/auth/admin/projects/{docs.client_id}"
    assert (
        await idp.put(
            f"{other}/members/{ann.id}/administrator",
            headers=bearer(dana),
            json={"administrator": True},
        )
    ).status_code == 403


async def test_the_project_list_says_what_a_person_can_do_in_each(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop, _ = await project(idp, "Shop")
    await project(idp, "Docs")
    _, dana = await project_admin(idp, shop)
    mine = (await idp.get("/auth/projects", headers=bearer(dana))).json()
    assert [(p["name"], p["can_manage"], p["administrator"]) for p in mine] == [
        ("Shop", True, True)
    ]
    root = await signed_in(idp)  # an instance administrator sees every project
    everything = (await idp.get("/auth/projects", headers=bearer(root))).json()
    assert {p["name"] for p in everything} == {"Shop", "Docs"} and all(
        p["can_manage"] for p in everything
    )


async def test_a_project_authenticator_locks_after_too_many_wrong_codes(idp) -> None:  # type: ignore[no-untyped-def]
    """TEST-001: the project's own attempt limit, separate from the account's."""
    ((shop, _),) = (await project(idp, "Shop"),)
    await sign_in_here(idp)
    user = await user_of(idp)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, shop.client_id, user.id)
    tok = await access(idp)
    body, codes = await enroll(idp, tok, shop.client_id)
    path = f"/auth/projects/{shop.client_id}/mfa/verify"
    for _ in range(idp.q.config.mfa_attempts):
        assert (
            await idp.post(path, headers=bearer(tok), json={"code": "000000"})
        ).status_code == 401
    # now even a right code is refused: the project's second step is locked
    locked = await idp.post(path, headers=bearer(tok), json={"code": codes[0]})
    assert locked.status_code == 401
    assert (await idp.get(f"/auth/projects/{shop.client_id}/mfa", headers=bearer(tok))).json()[
        "enabled"
    ] is True
    assert body["secret"]


async def test_a_person_can_disable_their_project_authenticator_with_a_valid_code(idp) -> None:  # type: ignore[no-untyped-def]
    """TEST-011: disabling needs a step-up and a valid code, then the secret is gone."""
    ((shop, _),) = (await project(idp, "Shop"),)
    await sign_in_here(idp)
    user = await user_of(idp)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, shop.client_id, user.id)
    tok = await access(idp)
    body, codes = await enroll(idp, tok, shop.client_id)
    path = f"/auth/projects/{shop.client_id}/mfa/disable"
    bad = await idp.post(path, headers=bearer(tok), json={"code": "000000"})
    assert bad.status_code in (401, 422)
    assert (await idp.get(f"/auth/projects/{shop.client_id}/mfa", headers=bearer(tok))).json()[
        "enabled"
    ] is True
    await idp.post("/auth/step-up", headers=bearer(tok), json={"password": PW})
    ok = await idp.post(path, headers=bearer(tok), json={"code": codes[0]})
    assert ok.status_code == 204, ok.text
    assert (await idp.get(f"/auth/projects/{shop.client_id}/mfa", headers=bearer(tok))).json()[
        "enabled"
    ] is False
    assert body["secret"]
