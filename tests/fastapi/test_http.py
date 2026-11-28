# SPDX-License-Identifier: Apache-2.0
"""End to end through HTTP: cookies, CSRF, errors and the dependencies a product uses."""

import base64
import uuid

import httpx
import jwt
import pyotp
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select

from http_helpers import (
    NEW,
    PW,
    Factory,
    bearer,
    bootstrap,
    build,
    csrf,
    login,
    make_user,
    signed_in,
)
from qauth import Scope
from qauth.models import INSTANCE_REALM_ID, AuditLog, Realm


@pytest.fixture
async def web(q, session_factory: Factory):  # type: ignore[no-untyped-def]
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.kit, c.q, c.factory = kit, q, session_factory  # type: ignore[attr-defined]
        yield c


# ---- public endpoints ----


async def test_config_is_public_and_responses_are_never_cached(web) -> None:  # type: ignore[no-untyped-def]
    r = await web.get("/auth/config")
    assert r.status_code == 200 and r.json()["signup_mode"] == "invite_only"
    assert r.json()["sso"] == [] and r.json()["password_login"] is True
    assert r.json()["password_min_length"] == 12  # the sign-up hint follows the configured minimum
    assert r.headers["cache-control"] == "no-store"


async def test_config_offers_setup_until_the_first_admin_exists(web) -> None:  # type: ignore[no-untyped-def]
    first = (await web.get("/auth/config")).json()
    assert first["setup"] is (
        web.q.config.setup_token is not None or web.q.config.allow_open_bootstrap
    )
    await bootstrap(web)
    assert (await web.get("/auth/config")).json()["setup"] is False


async def test_bootstrap_once_and_error_shape(web) -> None:  # type: ignore[no-untyped-def]
    body = await bootstrap(web)
    assert body["is_admin"] is True and not {"password", "password_hash"} & set(body)
    r = await web.post("/auth/bootstrap", json={"email": "b@example.com", "password": PW})
    assert r.status_code == 403 and r.json() == {"error": {"code": "signup_disabled"}}


async def test_validation_errors(web) -> None:  # type: ignore[no-untyped-def]
    assert (await web.post("/auth/login", json={"email": "a@b.co"})).status_code == 422
    huge = await web.post("/auth/login", json={"email": "a@b.co", "password": "x" * 5000})
    assert huge.status_code == 422
    echoed = await web.post("/auth/login", json={"email": "a.co", "password": 12345})
    assert echoed.status_code == 422 and "12345" not in echoed.text
    assert echoed.json()["error"]["code"] == "invalid_request"
    assert echoed.headers["cache-control"] == "no-store"
    weak = await web.post("/auth/bootstrap", json={"email": "a@example.com", "password": "short"})
    assert weak.status_code == 422 and weak.json()["error"] == {
        "code": "weak_password",
        "rules": ["min_length", "uppercase", "number", "symbol"],
    }


async def test_jwks_lets_another_service_verify_tokens(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    keys = (await web.get("/auth/jwks")).json()["keys"]
    key = next(k for k in keys if k["kid"] == jwt.get_unverified_header(token)["kid"])
    public = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(key["x"] + "=="))
    claims = jwt.decode(
        token,
        public,
        algorithms=["EdDSA"],
        issuer="qauth",
        options={"verify_exp": False, "verify_iat": False},
    )
    assert claims["typ"] == "access" and "sid" in claims and "sv" in claims


# ---- login, cookies and CSRF ----


async def test_login_sets_httponly_refresh_and_readable_csrf_cookies(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    r = await login(web)
    body = r.json()
    assert body["token_type"] == "bearer" and body["expires_in"] == 600
    assert "refresh_token" not in body or body["refresh_token"] is None
    cookies = {h.split("=")[0]: h for h in r.headers.get_list("set-cookie")}
    refresh, csrf_cookie = cookies["qauth_refresh"], cookies["qauth_csrf"]
    assert "HttpOnly" in refresh and "samesite=lax" in refresh.lower() and "Path=/" in refresh
    assert "HttpOnly" not in csrf_cookie  # JavaScript must be able to read the CSRF value


async def test_secure_cookies_use_the_host_prefix(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    app, _ = build(q, session_factory, cookie_secure=True)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://test"
    ) as c:
        await bootstrap(c)
        r = await login(c)
    names = [h.split("=")[0] for h in r.headers.get_list("set-cookie")]
    assert names == ["__Host-qauth_refresh", "__Host-qauth_csrf", "__Host-qauth_device"]
    for header in r.headers.get_list("set-cookie"):
        assert "Secure" in header and "Path=/" in header and "Domain" not in header


async def test_bearer_is_required(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    ok = await web.get("/auth/me", headers=bearer(token))
    assert ok.status_code == 200 and ok.json()["user"]["email"] == "root@example.com"
    for headers in ({}, bearer("garbage"), {"Authorization": "Basic abc"}):
        r = await web.get("/auth/me", headers=headers)
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
        assert r.json()["error"]["code"] == "invalid_token"


async def test_failed_login_and_lockout_report_retry_after(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(login_attempts=2, lockout_seconds=120)
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        await bootstrap(c)
        bad = await login(c, password="wrong wrong wrong")
        assert bad.status_code == 401 and bad.json() == {"error": {"code": "invalid_credentials"}}
        assert "retry-after" not in bad.headers
        await login(c, password="wrong wrong wrong")
        locked = await login(c)  # right password, but locked
        assert locked.status_code == 401 and locked.json() == bad.json()
        assert 100 <= int(locked.headers["retry-after"]) <= 120


async def test_refresh_needs_the_csrf_header(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    await login(web)
    forged = await web.post("/auth/refresh")  # a cross-site form post: cookie but no header
    assert forged.status_code == 403 and forged.json()["error"]["code"] == "csrf_failed"
    wrong = await web.post("/auth/refresh", headers={"X-CSRF-Token": "not-the-cookie"})
    assert wrong.status_code == 403
    ok = await web.post("/auth/refresh", headers=csrf(web))
    assert ok.status_code == 200 and ok.json()["access_token"]
    assert any(h.startswith("qauth_refresh=") for h in ok.headers.get_list("set-cookie"))


async def test_refresh_rotates_and_reuse_ends_the_session(web, clock) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    await login(web)
    stolen = web.cookies.get("qauth_refresh")
    first = await web.post("/auth/refresh", headers=csrf(web))
    assert first.status_code == 200 and web.cookies.get("qauth_refresh") != stolen
    clock.advance(seconds=30)
    web.cookies.set("qauth_refresh", stolen)  # the attacker replays the copied cookie
    replay = await web.post("/auth/refresh", headers=csrf(web))
    assert replay.status_code == 401
    cleared = [h for h in replay.headers.get_list("set-cookie") if "qauth_refresh" in h]
    assert cleared and "Max-Age=0" in cleared[0]
    web.cookies.set("qauth_refresh", "qr_whatever")
    web.cookies.set("qauth_csrf", "same")
    assert (await web.post("/auth/refresh", headers={"X-CSRF-Token": "same"})).status_code == 401
    assert (
        await web.get("/auth/me", headers=bearer(first.json()["access_token"]))
    ).status_code == 401


async def test_refresh_without_a_cookie_is_unauthorized(web) -> None:  # type: ignore[no-untyped-def]
    assert (await web.post("/auth/refresh")).status_code == 401


async def test_refresh_token_in_body_for_non_browser_clients(
    q, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(q.oidc, "enabled", lambda: True)  # only to register an app here
    app, _ = build(q, session_factory, refresh_in_body=True)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        await bootstrap(c)
        # SEC-430: without an app the first-party answer carries the cookie only
        assert (await login(c)).json()["refresh_token"] is None
        async with session_factory() as s:
            app_client, _ = await q.oidc.create_client(
                s, name="Cli", redirect_uris=["https://cli.example.test/cb"]
            )
            # sign in among the instance's own people; Postgres needs a realm row for the foreign key
            s.add(
                Realm(
                    id=INSTANCE_REALM_ID,
                    slug="instance-test",
                    name="Instance",
                    kind="standalone",
                    created_at=q.clock(),
                )
            )
            await s.flush()
            app_client.realm_id = INSTANCE_REALM_ID
            await s.commit()
        body = (await login(c, client_id=app_client.client_id)).json()
        assert body["refresh_token"]
        c.cookies.clear()
        r = await c.post("/auth/refresh", json={"refresh_token": body["refresh_token"]})
        assert r.status_code == 200 and r.json()["refresh_token"] != body["refresh_token"]


async def test_logout_with_the_cookie_ends_the_session(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    assert (await web.post("/auth/logout")).status_code == 403  # cookie but no CSRF header
    r = await web.post("/auth/logout", headers=csrf(web))
    assert r.status_code == 204 and any("Max-Age=0" in h for h in r.headers.get_list("set-cookie"))
    assert (await web.get("/auth/me", headers=bearer(token))).status_code == 401
    assert (await web.post("/auth/refresh", headers={"X-CSRF-Token": "x"})).status_code == 401
    assert (await web.post("/auth/logout")).status_code == 204  # idempotent


async def test_logout_with_a_bearer_token(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    web.cookies.clear()
    assert (await web.post("/auth/logout", headers=bearer(token))).status_code == 204
    assert (await web.get("/auth/me", headers=bearer(token))).status_code == 401


# ---- the signed-in person ----


async def test_sessions_and_logout_all(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    laptop = await signed_in(web)
    phone = (await login(web)).json()["access_token"]
    listed = (await web.get("/auth/sessions", headers=bearer(laptop))).json()
    assert len(listed) == 2 and sum(s["current"] for s in listed) == 1
    other = next(s for s in listed if not s["current"])
    assert (
        await web.delete(f"/auth/sessions/{other['id']}", headers=bearer(laptop))
    ).status_code == 204
    assert (await web.get("/auth/me", headers=bearer(phone))).status_code == 401
    assert (  # signing out an already signed-out device is harmless
        await web.delete(f"/auth/sessions/{other['id']}", headers=bearer(laptop))
    ).status_code == 204
    assert (
        await web.delete(f"/auth/sessions/{uuid.uuid4()}", headers=bearer(laptop))
    ).status_code == 404
    assert (await web.post("/auth/logout-all", headers=bearer(laptop))).status_code == 204
    assert (await web.get("/auth/me", headers=bearer(laptop))).status_code == 401


async def test_change_password_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    other = (await login(web)).json()["access_token"]
    bad = await web.post(
        "/auth/change-password",
        headers=bearer(token),
        json={"current_password": "nope nope nope", "new_password": NEW},
    )
    assert bad.status_code == 401
    ok = await web.post(
        "/auth/change-password",
        headers=bearer(token),
        json={"current_password": PW, "new_password": NEW},
    )
    assert ok.status_code == 204
    assert (await web.get("/auth/me", headers=bearer(token))).status_code == 200
    assert (await web.get("/auth/me", headers=bearer(other))).status_code == 401
    assert (await login(web, password=PW)).status_code == 401 and (
        await login(web, password=NEW)
    ).status_code == 200


async def test_must_change_password_blocks_product_routes_until_changed(web) -> None:  # type: ignore[no-untyped-def]
    await make_user(web, "temp@example.com")  # admin-created: the password is temporary
    r = await login(web, "temp@example.com")
    assert r.status_code == 200 and r.json()["must_change_password"] is True
    token = r.json()["access_token"]
    blocked = await web.get("/open", headers=bearer(token))
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "must_change_password"
    assert (
        await web.get("/auth/me", headers=bearer(token))
    ).status_code == 200  # account pages work
    done = await web.post(
        "/auth/change-password",
        headers=bearer(token),
        json={"current_password": PW, "new_password": NEW},
    )
    assert done.status_code == 204
    assert (await web.get("/open", headers=bearer(token))).json() == {"who": "temp@example.com"}


# ---- MFA over HTTP ----


async def enroll_over_http(c, token):  # type: ignore[no-untyped-def]
    await c.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    start = (await c.post("/auth/mfa/enroll", headers=bearer(token))).json()
    code = pyotp.TOTP(start["secret"]).at(int(c.q.clock().timestamp()))
    confirmed = await c.post("/auth/mfa/confirm", headers=bearer(token), json={"code": code})
    assert confirmed.status_code == 200 and len(confirmed.json()["recovery_codes"]) == 10
    c.q.clock.advance(seconds=30)  # the enrollment code's time step is used up
    return start["secret"]


async def test_setting_up_an_authenticator_needs_a_fresh_step_up(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)  # a session someone could have stolen: no password re-entered
    for path, body in (("/auth/mfa/enroll", None), ("/auth/mfa/confirm", {"code": "123456"})):
        r = await web.post(path, headers=bearer(token), json=body)
        assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required", path
    await enroll_over_http(web, token)  # the same steps work after the password is typed again


async def test_mfa_login_flow(web, clock) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    secret = await enroll_over_http(web, token)
    first = await login(web)
    assert first.status_code == 200 and first.json()["status"] == "mfa_required"
    assert "access_token" not in first.json() and not any(
        "qauth_refresh" in h for h in first.headers.get_list("set-cookie")
    )
    code = pyotp.TOTP(secret).at(int(clock().timestamp()))
    done = await web.post(
        "/auth/mfa/verify", json={"ticket": first.json()["mfa_ticket"], "code": code}
    )
    assert done.status_code == 200 and done.json()["status"] == "ok"
    assert any(h.startswith("qauth_refresh=") for h in done.headers.get_list("set-cookie"))
    wrong = await web.post(
        "/auth/mfa/verify", json={"ticket": first.json()["mfa_ticket"], "code": "000000"}
    )
    assert wrong.status_code == 401 and wrong.json()["error"]["code"] == "invalid_credentials"


async def test_restricted_admin_can_only_enroll(web, clock) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    clock.advance(days=8)  # the admin's 7 day grace period is over
    r = await login(web)
    assert r.json()["mfa_enrollment_required"] is True
    token = r.json()["access_token"]
    blocked = await web.get("/open", headers=bearer(token))
    assert (
        blocked.status_code == 403 and blocked.json()["error"]["code"] == "mfa_enrollment_required"
    )
    assert (await web.get("/auth/me", headers=bearer(token))).json()["restricted"] is True
    blocked_invites = await web.get("/auth/invitations", headers=bearer(token))
    assert blocked_invites.status_code == 403
    await enroll_over_http(web, token)
    assert (await web.get("/open", headers=bearer(token))).status_code == 200  # free at once


# ---- authorization dependencies ----


async def test_require_uses_a_scope_taken_from_the_path(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    user = await make_user(web, "ann@example.com", must_change_password=False)
    token = await signed_in(web, "ann@example.com")
    assert (await web.get("/w/w1/issues", headers=bearer(token))).status_code == 403
    async with web.factory() as session:
        await web.q.rbac.assign(session, user.id, "member", Scope("workspace", "w1"))
    assert (await web.get("/w/w1/issues", headers=bearer(token))).json() == {
        "who": "ann@example.com",
        "kind": "user",
    }
    assert (
        await web.get("/w/w2/issues", headers=bearer(token))
    ).status_code == 403  # other workspace
    admin = await signed_in(web)
    assert (
        await web.get("/w/w9/issues", headers=bearer(admin))
    ).status_code == 200  # instance admin


async def test_step_up_dependency(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    blocked = await web.post("/danger", headers=bearer(token))
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "step_up_required"
    bad = await web.post(
        "/auth/step-up", headers=bearer(token), json={"password": "wrong wrong wrong"}
    )
    assert bad.status_code == 401
    ok = await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    assert ok.status_code == 200 and ok.json()["valid_for"] == 300
    assert (await web.post("/danger", headers=bearer(token))).json() == {"done": True}


# ---- invitations ----


async def test_invitations_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    await make_user(web, "plain@example.com", must_change_password=False)
    admin = await signed_in(web)
    plain = await signed_in(web, "plain@example.com")
    assert (
        await web.get("/auth/invitations", headers=bearer(plain))
    ).status_code == 403  # no permission
    await web.post(
        "/auth/step-up", headers=bearer(admin), json={"password": PW}
    )  # SEC-141: a role needs it
    created = await web.post(
        "/auth/invitations",
        headers=bearer(admin),
        json={"role": "member", "scope_type": "workspace", "scope_id": "w1", "max_uses": 1},
    )
    assert created.status_code == 201
    token = created.json()["token"]
    assert token.startswith("qi_")
    listed = (await web.get("/auth/invitations", headers=bearer(admin))).json()
    assert (
        len(listed) == 1 and listed[0]["token"] is None and listed[0]["uses"] == 0
    )  # shown only once

    web.cookies.clear()
    reg = await web.post(
        "/auth/register", json={"token": token, "email": "new@example.com", "password": PW}
    )
    assert reg.status_code == 201 and reg.json()["email"] == "new@example.com"
    bad = await web.post(
        "/auth/register", json={"token": "qi_nope", "email": "x@example.com", "password": PW}
    )
    assert bad.status_code == 400 and bad.json() == {"error": {"code": "invitation_invalid"}}

    new_token = await signed_in(web, "new@example.com")
    assert (
        await web.get("/w/w1/issues", headers=bearer(new_token))
    ).status_code == 200  # invited as member of w1
    listed = (await web.get("/auth/invitations", headers=bearer(admin))).json()
    revoked = await web.delete(f"/auth/invitations/{listed[0]['id']}", headers=bearer(admin))
    assert revoked.status_code == 204
    again = await web.post(
        "/auth/register", json={"token": token, "email": "late@example.com", "password": PW}
    )
    assert again.status_code == 400


async def test_invitations_cannot_grant_more_than_the_inviter_holds(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    web.q.registry.set_role("recruiter", ["qauth.invitation.manage", "qplan.issue.create"])
    helper = await make_user(web, "helper@example.com", must_change_password=False)
    async with web.factory() as session:
        await web.q.rbac.assign(session, helper.id, "recruiter")
    token = await signed_in(web, "helper@example.com")
    await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    ok = await web.post("/auth/invitations", headers=bearer(token), json={"role": "member"})
    assert ok.status_code == 201
    for body in ({"role": "owner"}, {"role": "admin"}, {"make_admin": True}):
        r = await web.post("/auth/invitations", headers=bearer(token), json=body)
        assert (
            r.status_code == 403 and r.json()["error"]["code"] == "cannot_grant_more_than_you_hold"
        )


# ---- API tokens ----


async def test_api_tokens_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    user = await make_user(web, "ann@example.com", must_change_password=False)
    async with web.factory() as session:
        await web.q.rbac.assign(session, user.id, "member", Scope("workspace", "w1"))
    token = await signed_in(web, "ann@example.com")
    blocked = await web.post(  # a session that has not re-entered the password cannot mint one
        "/auth/api-tokens",
        headers=bearer(token),
        json={"name": "ci", "scopes": ["qplan.issue.create"]},
    )
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "step_up_required"
    await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    created = await web.post(
        "/auth/api-tokens",
        headers=bearer(token),
        json={
            "name": "ci",
            "scopes": ["qplan.issue.create"],
            "bound_scope_type": "workspace",
            "bound_scope_id": "w1",
        },
    )
    assert created.status_code == 201
    secret = created.json()["token"]
    assert (
        secret.startswith("q_")
        and (await web.get("/auth/api-tokens", headers=bearer(token))).json()[0]["token"] is None
    )

    web.cookies.clear()
    assert (await web.get("/w/w1/issues", headers=bearer(secret))).json() == {
        "who": "ann@example.com",
        "kind": "token",
    }
    assert (
        await web.get("/w/w2/issues", headers=bearer(secret))
    ).status_code == 403  # outside the binding
    assert (
        await web.get("/auth/sessions", headers=bearer(secret))
    ).status_code == 403  # tokens manage no accounts
    assert (
        await web.post(
            "/auth/api-tokens",
            headers=bearer(secret),
            json={"name": "x", "scopes": ["qplan.issue.create"]},
        )
    ).status_code == 403
    assert (
        await web.post("/danger", headers=bearer(secret))
    ).status_code == 403  # and never step up

    token_id = created.json()["id"]
    assert (
        await web.delete(f"/auth/api-tokens/{token_id}", headers=bearer(token))
    ).status_code == 204
    assert (await web.get("/w/w1/issues", headers=bearer(secret))).status_code == 401
    bad = await web.post(
        "/auth/api-tokens", headers=bearer(token), json={"name": "x", "scopes": ["nope.nope.nope"]}
    )
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_scope"


# ---- client address ----


async def test_forwarded_header_is_ignored_unless_the_proxy_is_trusted(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    for trusted, expected in (((), "127.0.0.1"), (("127.0.0.1",), "203.0.113.50")):
        q = make_qauth(trusted_proxies=trusted)
        app, _ = build(q, session_factory)
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            await c.post(
                "/auth/login",
                json={"email": "who@example.com", "password": PW},
                headers={"X-Forwarded-For": "203.0.113.50, 127.0.0.1"},
            )
        async with session_factory() as s:
            row = (
                (
                    await s.execute(
                        select(AuditLog)
                        .where(AuditLog.event == "auth.sign_in_failed")
                        .order_by(AuditLog.id.desc())
                    )
                )
                .scalars()
                .first()
            )
        assert row.ip == expected, trusted


def test_client_ip_picks_the_first_untrusted_hop() -> None:
    from starlette.requests import Request as StarletteRequest

    from qauth.fastapi.net import client_ip, parse_networks

    def req(peer: str, xff: str) -> StarletteRequest:
        scope = {
            "type": "http",
            "client": (peer, 1),
            "headers": [(b"x-forwarded-for", xff.encode())] if xff else [],
        }
        return StarletteRequest(scope)

    trusted = parse_networks(["10.0.0.0/8", "192.168.1.1"])
    assert client_ip(req("10.1.1.1", "203.0.113.9, 10.2.2.2"), trusted) == "203.0.113.9"
    assert (
        client_ip(req("10.1.1.1", "198.51.100.1, 203.0.113.9, 10.2.2.2"), trusted) == "203.0.113.9"
    )  # spoofed left side ignored
    assert client_ip(req("8.8.8.8", "203.0.113.9"), trusted) == "8.8.8.8"  # peer not trusted
    assert client_ip(req("10.1.1.1", "not-an-ip, 10.9.9.9"), trusted) == "10.1.1.1"
    assert client_ip(req("10.1.1.1", ""), trusted) == "10.1.1.1"
    assert client_ip(req("10.1.1.1", "203.0.113.9"), []) == "10.1.1.1"


def test_a_client_request_id_is_kept_only_when_it_looks_like_one() -> None:
    from starlette.requests import Request as StarletteRequest

    from qauth.fastapi.net import request_context

    def with_id(value: str) -> str:
        scope = {
            "type": "http",
            "client": ("203.0.113.9", 1),
            "headers": [(b"x-request-id", value.encode())] if value else [],
        }
        return request_context(StarletteRequest(scope), []).request_id

    good = "3f2b8c1e-5d4a-4e6f-9a7b-0c1d2e3f4a5b"
    assert with_id(good) == good and with_id("deadbeef01") == "deadbeef01"
    for bad in (
        "",
        "short",
        "x" * 20,
        "ok\nforged log line",
        "<script>alert(1)</script>",
        "a" * 65,
    ):
        out = with_id(bad)
        assert out != bad and len(out) == 32 and out.isalnum()


def test_rate_limit_key_masks_ipv6_to_a_64() -> None:
    from qauth.config import RequestContext

    a = RequestContext(ip="2001:db8:1:2:aaaa:bbbb:cccc:dddd").ip_key
    assert a == RequestContext(ip="2001:db8:1:2::1").ip_key
    assert a != RequestContext(ip="2001:db8:1:3::1").ip_key
    assert RequestContext(ip="203.0.113.9").ip_key == "203.0.113.9"
    assert RequestContext(ip="").ip_key == "unknown"


async def test_public_config_is_kept_for_a_few_seconds(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SRV-072: a second page load inside the window runs no queries."""
    from sqlalchemy import event

    q = make_qauth(public_config_cache_seconds=30)
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        first = await c.get("/auth/config")
        seen: list[str] = []
        async with session_factory() as s:
            engine = s.get_bind()  # type: ignore[assignment]
        event.listen(engine, "before_cursor_execute", lambda *a: seen.append(a[2]))
        second = await c.get("/auth/config")
        assert second.json() == first.json() and seen == []


async def test_the_first_administrator_ends_the_cached_setup_offer(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SRV-072 kept /config for a few seconds, so the sign-in page offered "Set up" after the first
    administrator existed; creating one now drops the cached answer."""
    q = make_qauth(public_config_cache_seconds=30)
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        assert (await c.get("/auth/config")).json()["setup"] is True
        made = await c.post("/auth/bootstrap", json={"email": "root@example.com", "password": PW})
        assert made.status_code == 201, made.text
        assert (await c.get("/auth/config")).json()["setup"] is False


async def test_role_invitations_need_an_address_or_one_use_and_die_with_their_creator(web) -> None:  # type: ignore[no-untyped-def]
    """SEC-141, SEC-116."""
    await bootstrap(web)
    admin = await signed_in(web)
    bare = await web.post("/auth/invitations", headers=bearer(admin), json={"role": "member"})
    assert bare.status_code == 403 and bare.json()["error"]["code"] == "step_up_required"
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    many = await web.post(
        "/auth/invitations", headers=bearer(admin), json={"role": "member", "max_uses": 5}
    )
    assert (
        many.status_code == 422
        and many.json()["error"]["code"] == "role_invitation_needs_address_or_single_use"
    )
    one = await web.post("/auth/invitations", headers=bearer(admin), json={"role": "member"})
    assert one.status_code == 201, one.text
    # the creator is disabled: the link no longer works
    async with web.factory() as s:
        from sqlalchemy import update

        from qauth.models import User

        await s.execute(
            update(User).where(User.email == "root@example.com").values(status="disabled")
        )
        await s.commit()
    r = await web.post(
        "/auth/register",
        json={"token": one.json()["token"], "email": "new@example.com", "password": PW},
    )
    assert r.status_code in (400, 403), r.text
