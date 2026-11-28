# SPDX-License-Identifier: Apache-2.0
"""Mail links that point to the app: an app with its own sign-in screens is not sent to QAuth's."""

import re

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, REDIRECT, app_in, group, pool_boss
from http_helpers import PW, Factory, bearer, bootstrap, build
from qauth.email import MemoryMailer
from qauth.models import OutboxMessage

APP = "https://qbase.example.com"


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST, mailer=MemoryMailer())
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def mails(idp, to):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        rows = (
            await s.execute(
                select(OutboxMessage)
                .where(OutboxMessage.to_address == to)
                .order_by(OutboxMessage.created_at)
            )
        ).scalars()
        return [r.body for r in rows]


async def with_app(idp):  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    realm = await group(idp)
    one = await app_in(idp, "QBase", realm)
    async with idp.factory() as s:
        await idp.q.oidc.update_client(
            s, one.client_id, redirect_uris=[f"{APP}/callback", REDIRECT]
        )
    _, boss = await pool_boss(idp, one)
    return realm, one, boss


async def set_links(idp, one, boss, **links):  # type: ignore[no-untyped-def]
    await idp.post("/auth/step-up", headers=bearer(boss), json={"password": PW})
    return await idp.put(
        f"/auth/admin/projects/{one.client_id}/mail-links", headers=bearer(boss), json=links
    )


async def test_the_links_in_an_apps_mail_lead_into_the_app(idp) -> None:  # type: ignore[no-untyped-def]
    realm, one, boss = await with_app(idp)
    # before: QAuth's own pages
    async with idp.factory() as s:
        await idp.q.accounts.create_user(
            s, email="ann@example.com", password=PW, realm_id=realm, must_change_password=False
        )
    await idp.post(
        "/auth/forgot-password", json={"email": "ann@example.com", "client_id": one.client_id}
    )
    before = (await mails(idp, "ann@example.com"))[-1]
    assert f"{ISSUER_HOST}/reset-password?token=" in before

    r = await set_links(
        idp,
        one,
        boss,
        verify=f"{APP}/verify-email?token={{token}}",
        reset=f"{APP}/reset/{{token}}",
        invite=f"{APP}/join?invite={{token}}",
        email_change=f"{APP}/confirm-email/{{token}}",
    )
    assert r.status_code == 200 and r.json()["reset"] == f"{APP}/reset/{{token}}"
    view = (await idp.get(f"/auth/admin/projects/{one.client_id}", headers=bearer(boss))).json()
    assert view["mail_links"]["verify"].startswith(APP)

    # password reset: the app's own page
    await idp.post(
        "/auth/forgot-password", json={"email": "ann@example.com", "client_id": one.client_id}
    )
    reset = (await mails(idp, "ann@example.com"))[-1]
    token = re.search(rf"{re.escape(APP)}/reset/(\S+)", reset)
    assert token and ISSUER_HOST not in reset
    # the token in that link works against QAuth's API
    done = await idp.post(
        "/auth/reset-password",
        json={"token": token.group(1), "new_password": "A-brand-new-Passphrase-77!"},
    )
    assert done.status_code == 204

    # invitation: the app's own page
    inv = await idp.post(
        f"/auth/admin/projects/{one.client_id}/invitations",
        headers=bearer(boss),
        json={"email": "bob@example.com", "send_email": True},
    )
    assert inv.status_code == 201 and inv.json()["token"] is None  # emailed, never shown
    invite = (await mails(idp, "bob@example.com"))[-1]
    link = re.search(rf"{re.escape(APP)}/join\?invite=(\S+)", invite)
    assert link
    reg = await idp.post(
        "/auth/register", json={"token": link.group(1), "email": "bob@example.com", "password": PW}
    )
    assert reg.status_code == 201

    # verification: a person whose address is not yet proven is sent to the app too
    async with idp.factory() as s:
        cat = await idp.q.accounts.create_user(
            s,
            email="cat@example.com",
            password=PW,
            realm_id=realm,
            must_change_password=False,
            send_verification=False,
        )
        await idp.q.recovery.send_verification(s, cat)
    assert any(f"{APP}/verify-email?token=" in m for m in await mails(idp, "cat@example.com"))


async def test_an_app_without_links_and_qauths_own_people_keep_the_default(idp) -> None:  # type: ignore[no-untyped-def]
    _realm, one, boss = await with_app(idp)
    other = await app_in(idp, "Wiki")  # an app with its own people, no links set
    async with idp.factory() as s:
        await idp.q.accounts.create_user(
            s,
            email="eve@example.com",
            password=PW,
            realm_id=other.realm_id,
            must_change_password=False,
        )
        await idp.q.accounts.create_user(
            s, email="root2@example.com", password=PW, is_admin=True, must_change_password=False
        )
    await set_links(idp, one, boss, reset=f"{APP}/reset/{{token}}")
    await idp.post(
        "/auth/forgot-password", json={"email": "eve@example.com", "client_id": other.client_id}
    )
    assert f"{ISSUER_HOST}/reset-password?token=" in (await mails(idp, "eve@example.com"))[-1]
    await idp.post("/auth/forgot-password", json={"email": "root2@example.com"})
    assert f"{ISSUER_HOST}/reset-password?token=" in (await mails(idp, "root2@example.com"))[-1]
    # clearing goes back to QAuth's page
    r = await set_links(idp, one, boss)
    assert r.status_code == 200 and r.json() == {
        "verify": None,
        "reset": None,
        "invite": None,
        "email_change": None,
    }
    async with idp.factory() as s:
        assert (await idp.q.projects.view(s, one.client_id))["mail_links"] == {}


async def test_a_template_must_stay_on_an_address_the_app_registered(idp) -> None:  # type: ignore[no-untyped-def]
    _realm, one, boss = await with_app(idp)
    for bad in (
        "https://evil.example.com/reset?token={token}",  # not the app's address
        f"{APP}/reset",  # no token
        f"{APP}/reset?token={{token}}&again={{token}}",  # twice
        "http://qbase.example.com/reset?token={token}",  # not https
        "https://user:pw@qbase.example.com/reset?token={token}",
        "javascript:alert({token})",
    ):
        r = await set_links(idp, one, boss, reset=bad)
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_mail_link", bad
    # the local development address is fine
    async with idp.factory() as s:
        await idp.q.oidc.update_client(s, one.client_id, redirect_uris=["http://localhost:3000/cb"])
    assert (
        await set_links(idp, one, boss, reset="http://localhost:3000/reset/{token}")
    ).status_code == 200


async def test_only_the_apps_administrators_set_the_links(idp) -> None:  # type: ignore[no-untyped-def]
    from http_helpers import signed_in

    realm, one, _boss = await with_app(idp)
    async with idp.factory() as s:
        await idp.q.accounts.create_user(
            s, email="mem@example.com", password=PW, realm_id=realm, must_change_password=False
        )
        member = await idp.q.accounts.get_by_email(s, "mem@example.com", realm)
        await idp.q.projects.add_member(s, one.client_id, member.id)
    plain = await signed_in(idp, "mem@example.com", one.client_id)
    r = await idp.put(
        f"/auth/admin/projects/{one.client_id}/mail-links",
        headers=bearer(plain),
        json={"reset": f"{APP}/r/{{token}}"},
    )
    assert r.status_code == 403
    assert (
        await idp.put(f"/auth/admin/projects/{one.client_id}/mail-links", json={})
    ).status_code == 401
