# SPDX-License-Identifier: Apache-2.0
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from sqlalchemy import select

from fake_idp import FakeIdp
from http_helpers import PW, Factory, bearer, bootstrap, build, make_user, signed_in
from qauth.models import AuditLog, AuthIdentity

SITE = "https://app.example.com"


@pytest.fixture
async def web(make_qauth, session_factory: Factory, clock):  # type: ignore[no-untyped-def]
    q = make_qauth(public_url=SITE, allow_private_idp=True)
    idp = FakeIdp()
    idp.now = clock().timestamp()
    q.sso.client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(idp.handler))
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory, c.idp = q, session_factory, idp  # type: ignore[attr-defined]
        yield c


async def add_provider(web, **kw):  # type: ignore[no-untyped-def]
    async with web.factory() as s:
        await web.q.sso.create_provider(
            s,
            slug="corp",
            label="Company login",
            issuer=FakeIdp.issuer,
            client_id="qauth-client",
            client_secret="idp-client-secret",
            **kw,
        )


async def new_invite(web, **kw) -> str:  # type: ignore[no-untyped-def]
    async with web.factory() as s:
        return (await web.q.invitations.create(s, **kw))[1]


async def browser_login(
    web, *, invite=None, nxt=None, sub="u1", email="ann@example.com", verified=True, **extra
):  # type: ignore[no-untyped-def]
    params = {k: v for k, v in {"invite": invite, "next": nxt}.items() if v}
    start = await web.get("/auth/sso/corp/login", params=params)
    assert start.status_code == 302
    location = start.headers["location"]
    code = web.idp.authorize(location, sub=sub, email=email, verified=verified, **extra)
    state = parse_qs(urlsplit(location).query)["state"][0]
    return start, await web.get("/auth/sso/corp/callback", params={"code": code, "state": state})


async def test_config_lists_providers_and_the_password_switch(web) -> None:  # type: ignore[no-untyped-def]
    assert (await web.get("/auth/config")).json()["sso"] == []
    await add_provider(web)
    config = (await web.get("/auth/config")).json()
    assert config["sso"] == ["corp"] and config["sso_providers"] == [
        {"slug": "corp", "label": "Company login"}
    ]
    assert config["password_login"] is True


async def test_the_browser_flow_end_to_end(web) -> None:  # type: ignore[no-untyped-def]
    await add_provider(web)
    start, finish = await browser_login(web, invite=await new_invite(web), nxt="/projects")
    location = urlsplit(start.headers["location"])
    assert (
        f"{location.scheme}://{location.netloc}{location.path}"
        == "https://idp.example.com/authorize"
    )
    cookie = next(h for h in start.headers.get_list("set-cookie") if h.startswith("qauth_sso="))
    assert "HttpOnly" in cookie and "samesite=lax" in cookie.lower() and "Max-Age=600" in cookie
    assert finish.status_code == 302 and finish.headers["location"] == f"{SITE}/projects"
    names = {h.split("=")[0] for h in finish.headers.get_list("set-cookie")}
    assert {"qauth_refresh", "qauth_csrf"} <= names  # the page now refreshes for an access token
    assert any(
        "qauth_sso=" in h and "Max-Age=0" in h for h in finish.headers.get_list("set-cookie")
    )
    refreshed = await web.post(
        "/auth/refresh", headers={"X-CSRF-Token": web.cookies.get("qauth_csrf")}
    )
    assert refreshed.status_code == 200
    me = await web.get("/auth/me", headers=bearer(refreshed.json()["access_token"]))
    assert (
        me.json()["user"]["email"] == "ann@example.com"
        and me.json()["user"]["mfa_enabled"] is False
    )


async def test_failures_land_on_the_login_page_and_clear_the_cookie(web) -> None:  # type: ignore[no-untyped-def]
    await add_provider(web)
    start = await web.get("/auth/sso/corp/login")
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    bad_state = await web.get("/auth/sso/corp/callback", params={"code": "x", "state": "wrong"})
    assert bad_state.headers["location"] == f"{SITE}/login?error=sso_failed"
    assert any(
        "qauth_sso=" in h and "Max-Age=0" in h for h in bad_state.headers.get_list("set-cookie")
    )
    refused = await web.get(
        "/auth/sso/corp/callback", params={"error": "access_denied", "state": state}
    )
    assert refused.headers["location"] == f"{SITE}/login?error=sso_failed"
    web.cookies.clear()  # a browser that lost the state cookie
    no_cookie = await web.get("/auth/sso/corp/callback", params={"code": "x", "state": state})
    assert no_cookie.status_code == 302 and "error=sso_failed" in no_cookie.headers["location"]
    unknown = await web.get("/auth/sso/nope/login")
    assert unknown.headers["location"] == f"{SITE}/login?error=provider_not_found"
    _, stranger = await browser_login(web, sub="stranger", email="stranger@example.com")
    assert stranger.headers["location"] == f"{SITE}/login?error=sso_not_invited"
    assert "qauth_refresh" not in str(stranger.headers.get_list("set-cookie"))
    async with web.factory() as s:
        reasons = [
            r.details["reason"]
            for r in (
                await s.execute(select(AuditLog).where(AuditLog.event == "auth.sso_failed"))
            ).scalars()
        ]
    assert "state_mismatch" in reasons and "no_account_or_invitation" in reasons


async def test_the_login_page_error_never_echoes_input(web) -> None:  # type: ignore[no-untyped-def]
    await add_provider(web)
    r = await web.get("/auth/sso/corp/callback", params={"code": "<script>", "state": "<script>"})
    assert (
        r.headers["location"] == f"{SITE}/login?error=sso_failed"
        and "script" not in r.headers["location"]
    )


async def test_backchannel_logout_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await add_provider(web)
    _, finish = await browser_login(web, invite=await new_invite(web), sid="sid-7")
    assert finish.status_code == 302
    access = (
        await web.post("/auth/refresh", headers={"X-CSRF-Token": web.cookies.get("qauth_csrf")})
    ).json()["access_token"]
    web.cookies.clear()
    form = {"content-type": "application/x-www-form-urlencoded"}
    bad = await web.post(
        "/auth/sso/corp/backchannel-logout", headers=form, content=b"logout_token=garbage"
    )
    assert (
        bad.status_code == 400
        and bad.json() == {"error": "invalid_request"}
        and bad.headers["cache-control"] == "no-store"
    )
    assert (
        await web.post("/auth/sso/corp/backchannel-logout", headers=form, content=b"")
    ).status_code == 400
    token = web.idp.logout_token(sub="u1", sid="sid-7")
    ok = await web.post(
        "/auth/sso/corp/backchannel-logout", headers=form, content=f"logout_token={token}".encode()
    )
    assert ok.status_code == 200 and ok.headers["cache-control"] == "no-store"
    assert (await web.get("/auth/me", headers=bearer(access))).status_code == 401


async def test_sso_step_up_endpoint(web) -> None:  # type: ignore[no-untyped-def]
    await add_provider(web)
    _, finish = await browser_login(
        web, invite=await new_invite(web, make_admin=True), nxt="/admin"
    )
    access = (
        await web.post("/auth/refresh", headers={"X-CSRF-Token": web.cookies.get("qauth_csrf")})
    ).json()["access_token"]
    assert (
        await web.post("/auth/step-up", headers=bearer(access), json={"password": PW})
    ).status_code == 401  # no password
    r = await web.post("/auth/sso/corp/step-up", params={"next": "/admin"}, headers=bearer(access))
    assert r.status_code == 200 and "max_age=0" in r.json()["url"]
    code = web.idp.authorize(r.json()["url"], sub="u1", email="ann@example.com")
    state = parse_qs(urlsplit(r.json()["url"]).query)["state"][0]
    back = await web.get("/auth/sso/corp/callback", params={"code": code, "state": state})
    assert back.headers["location"] == f"{SITE}/admin" and "qauth_refresh" not in str(
        back.headers.get_list("set-cookie")
    )
    assert (await web.get("/auth/me", headers=bearer(access))).json()["step_up_fresh"] is True
    assert (await web.post("/auth/sso/corp/step-up")).status_code == 401  # needs a signed-in person
    assert finish


async def test_provider_administration_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    await make_user(web, "plain@example.com", must_change_password=False)
    plain, admin = await signed_in(web, "plain@example.com"), await signed_in(web)
    body = {
        "slug": "corp",
        "label": "Company login",
        "issuer": FakeIdp.issuer,
        "client_id": "qauth-client",
        "client_secret": "idp-client-secret",
        "allowed_domains": ["example.com"],
    }
    assert (await web.get("/auth/admin/sso-providers", headers=bearer(plain))).status_code == 403
    assert (await web.post("/auth/admin/sso-providers", headers=bearer(admin), json=body)).json()[
        "error"
    ]["code"] == "step_up_required"
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    made = await web.post("/auth/admin/sso-providers", headers=bearer(admin), json=body)
    assert (
        made.status_code == 201
        and made.json()["slug"] == "corp"
        and made.json()["secret_set"] is True
    )
    assert "idp-client-secret" not in made.text
    listed = (await web.get("/auth/admin/sso-providers", headers=bearer(admin))).json()
    assert [p["slug"] for p in listed] == ["corp"] and "idp-client-secret" not in str(listed)
    assert (
        await web.post("/auth/admin/sso-providers", headers=bearer(admin), json=body)
    ).status_code == 409
    bad = await web.post(
        "/auth/admin/sso-providers",
        headers=bearer(admin),
        json={**body, "slug": "x2", "issuer": "http://insecure.example.com"},
    )
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_issuer"
    info = await web.post("/auth/admin/sso-providers/corp/test", headers=bearer(admin))
    assert info.json()["issuer"] == FakeIdp.issuer and info.json()["keys"] == 1
    patched = await web.patch(
        "/auth/admin/sso-providers/corp",
        headers=bearer(admin),
        json={"label": "Renamed", "enabled": False},
    )
    assert patched.json()["label"] == "Renamed" and patched.json()["enabled"] is False
    assert (await web.get("/auth/config")).json()["sso"] == []  # disabled providers are not offered


async def test_password_login_switch_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    refused = await web.put(
        "/auth/admin/password-login", headers=bearer(admin), json={"enabled": False}
    )
    assert refused.status_code == 409 and refused.json()["error"]["code"] == "no_sso_provider"
    await add_provider(web)
    unproven = await web.put(
        "/auth/admin/password-login", headers=bearer(admin), json={"enabled": False}
    )  # SRV-069: a provider exists, but this administrator never signed in through it
    assert unproven.status_code == 409 and unproven.json()["error"]["code"] == "sso_not_verified"
    async with web.factory() as s:
        provider = (await web.q.sso.list_providers(s))[0]
        root = await web.q.accounts.get_by_email(s, "root@example.com")
        s.add(
            AuthIdentity(
                user_id=root.id,
                provider_id=provider.id,
                subject="root-sub",
                created_at=web.q.clock(),
            )
        )
        await s.commit()
    assert (
        await web.put("/auth/admin/password-login", headers=bearer(admin), json={"enabled": False})
    ).status_code == 204
    assert (await web.get("/auth/config")).json()["password_login"] is False
    r = await web.post("/auth/login", json={"email": "root@example.com", "password": PW})
    assert r.status_code == 401 and r.json() == {"error": {"code": "invalid_credentials"}}
    assert (
        await web.get("/auth/me", headers=bearer(admin))
    ).status_code == 200  # signed-in sessions are untouched


async def test_a_settings_manager_who_is_not_an_instance_admin_cannot_change_identity_providers(
    web,
) -> None:  # type: ignore[no-untyped-def]
    """SEC-054: providers decide who can sign in as anyone, so settings.manage is not enough."""
    await bootstrap(web)
    user = await make_user(web, "mgr@example.com", must_change_password=False)
    async with web.factory() as s:
        await web.q.rbac.create_role(s, "settingsmgr", ["qauth.settings.manage"])
        await web.q.rbac.assign(s, user.id, "settingsmgr")
    mgr = await signed_in(web, "mgr@example.com")
    await web.post("/auth/step-up", headers=bearer(mgr), json={"password": PW})
    body = {
        "slug": "rogue",
        "label": "Rogue",
        "issuer": FakeIdp.issuer,
        "client_id": "c",
        "client_secret": "s",
    }
    assert (await web.get("/auth/admin/sso-providers", headers=bearer(mgr))).status_code == 200
    made = await web.post("/auth/admin/sso-providers", headers=bearer(mgr), json=body)
    assert made.status_code == 403


async def test_an_admin_links_sso_from_a_stepped_up_session_and_then_signs_in(web) -> None:  # type: ignore[no-untyped-def]
    """SEC-054: an admin is not linked by email, but can attach the provider while signed in."""
    await add_provider(web)
    await bootstrap(web)
    admin = await signed_in(web)
    # signing in by SSO as the admin's address does not link by email
    _, refused = await browser_login(web, sub="adm", email="root@example.com")
    assert "error" in refused.headers["location"] or "qauth_refresh" not in str(
        refused.headers.get_list("set-cookie")
    )
    # linking needs a fresh step-up
    assert (await web.post("/auth/sso/corp/link", headers=bearer(admin))).status_code == 403
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    r = await web.post("/auth/sso/corp/link", headers=bearer(admin))
    assert r.status_code == 200 and "max_age=0" in r.json()["url"]
    code = web.idp.authorize(r.json()["url"], sub="adm", email="root@example.com")
    state = parse_qs(urlsplit(r.json()["url"]).query)["state"][0]
    back = await web.get("/auth/sso/corp/callback", params={"code": code, "state": state})
    assert back.status_code in (302, 303, 307)
    _, signed = await browser_login(web, sub="adm", email="root@example.com")
    assert "qauth_refresh" in str(signed.headers.get_list("set-cookie"))
