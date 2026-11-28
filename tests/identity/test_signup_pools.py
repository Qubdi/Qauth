# SPDX-License-Identifier: Apache-2.0
"""Self sign-up for a group or app: opt in, limited to email domains, and the person is a member
only once their address is verified."""

import re

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, app_in, group, pool_boss
from http_helpers import PW, Factory, bearer, bootstrap, build
from qauth.email import MemoryMailer
from qauth.models import OutboxMessage, ProjectMember, User


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST, mailer=MemoryMailer())
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def link_token(idp, to):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        rows = (
            (
                await s.execute(
                    select(OutboxMessage)
                    .where(OutboxMessage.to_address == to)
                    .order_by(OutboxMessage.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
    return re.search(r"token=([\w-]+)", rows[0].body).group(1)  # type: ignore[union-attr]


async def test_people_join_a_group_with_a_company_address_once_it_is_verified(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    realm = await group(idp)
    one, two = await app_in(idp, "One", realm), await app_in(idp, "Two", realm)
    root, boss = await pool_boss(idp, one)
    async with (
        idp.factory() as s
    ):  # SEC-171: group-wide settings need the administrator of every app
        who = await idp.q.accounts.get_by_email(s, "boss@shop.example.com", realm)
        await idp.q.projects.add_member(s, two.client_id, who.id, administrator=True)
    base = f"/auth/admin/projects/{one.client_id}/signup"

    # by default nobody joins without an invitation, and QAuth's own administrators cannot change it
    assert (await idp.get("/auth/config", params={"client_id": one.client_id})).json()[
        "signup_mode"
    ] == "invite_only"
    body = {"email": "ann@acme.com", "password": PW, "client_id": one.client_id}
    assert (await idp.post("/auth/register", json=body)).status_code == 403
    assert (await idp.put(base, headers=bearer(root), json={"mode": "open"})).status_code == 403

    opened = await idp.put(
        base, headers=bearer(boss), json={"mode": "open", "domains": ["@Acme.com"]}
    )
    assert opened.status_code == 200 and opened.json()["domains"] == ["acme.com"]
    # the whole group is open, and QAuth's own sign-up is not
    cfg = lambda cid: idp.get("/auth/config", params={"client_id": cid} if cid else {})
    assert (await cfg(two.client_id)).json()["signup_mode"] == "open"
    assert (await cfg(None)).json()["signup_mode"] != "open"

    # a domain counts only once its owner has proved it with a DNS record
    unproved = await idp.post("/auth/register", json=body)
    assert (
        unproved.status_code == 403
        and unproved.json()["error"]["code"] == "email_domain_not_allowed"
    )
    shown = (
        await idp.get(f"/auth/admin/projects/{one.client_id}/domains", headers=bearer(boss))
    ).json()
    assert [(d["domain"], d["verified"]) for d in shown] == [("acme.com", False)]

    async def dns(name):  # type: ignore[no-untyped-def]
        return [shown[0]["record_value"]] if name == shown[0]["record_name"] else []

    idp.q.domains.lookup = dns
    await idp.post("/auth/step-up", headers=bearer(boss), json={"password": PW})
    done = await idp.post(
        f"/auth/admin/projects/{one.client_id}/domains/acme.com/verify", headers=bearer(boss)
    )
    assert done.status_code == 200 and done.json()["verified"] is True

    wrong = await idp.post("/auth/register", json={**body, "email": "eve@other.com"})
    assert wrong.status_code == 403 and wrong.json()["error"]["code"] == "email_domain_not_allowed"
    made = await idp.post("/auth/register", json=body)
    assert made.status_code == 201 and made.json()["client_id"] == one.client_id

    # nothing works until the address is proven, and then the person is in every app of the group
    login = {"email": "ann@acme.com", "password": PW, "client_id": one.client_id}
    assert (await idp.post("/auth/login", json=login)).json()["error"][
        "code"
    ] == "email_not_verified"
    token = await link_token(idp, "ann@acme.com")
    assert (await idp.post("/auth/verify-email", json={"token": token})).status_code == 204
    assert (await idp.post("/auth/login", json=login)).status_code == 200
    async with idp.factory() as s:
        joined = set(
            (
                await s.execute(
                    select(ProjectMember.client_id)
                    .join_from(ProjectMember, User)
                    .where(User.email == "ann@acme.com")
                )
            ).scalars()
        )
        assert joined == {one.client_id, two.client_id}
        # no role is given: an app decides what the person may do
        assert await idp.q.rbac.list_assignments(s) == []


async def test_opening_sign_up_needs_working_email(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    _root, boss = await pool_boss(idp, shop)
    idp.q.mailer = None  # nobody could verify an address now
    r = await idp.put(
        f"/auth/admin/projects/{shop.client_id}/signup", headers=bearer(boss), json={"mode": "open"}
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "email_not_set_up"
