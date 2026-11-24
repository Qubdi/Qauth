# SPDX-License-Identifier: Apache-2.0
"""qauth as an OpenID Connect provider, and a second qauth signing people in through it."""

import base64
import hashlib
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from sqlalchemy import select

from http_helpers import (
    PW,
    Factory,
    bearer,
    bootstrap,
    build,
    group_id,
    make_user,
    pool_user,
    signed_in,
)
from qauth.errors import AuthError, Conflict, NotFound
from qauth.models import AuditLog, OidcGrant

ISSUER_HOST = "https://id.example.com"
ISSUER = f"{ISSUER_HOST}/auth/oidc"
REDIRECT = "https://shop.example.com/callback"
VERIFIER = "v" * 64


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


CHALLENGE = b64(hashlib.sha256(VERIFIER.encode()).digest())


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST, allow_private_webhooks=True)
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def register(idp, **kw):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        args = {
            "name": "Shop",
            "redirect_uris": [REDIRECT],
            "scopes": ["openid", "profile", "email", "roles"],
        }
        made = await idp.q.oidc.create_client(
            s, **{**args, "realm_id": await group_id(idp), **kw}
        )
        # most of these tests are about the protocol, not membership: let everyone in
        await idp.q.projects.update(s, made[0].client_id, access="everyone")
        idp.last_client = made[0].client_id  # people sign in among its pool
        return made


def authorize_params(client_id: str, **kw: str) -> dict[str, str]:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "scope": "openid email roles",
        "state": "st-1",
        "nonce": "no-1",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(kw)
    return {k: v for k, v in params.items() if v is not None}


async def sign_in_here(idp, email="ann@example.com", *, verified=False):  # type: ignore[no-untyped-def]
    # with an app registered the person belongs to its pool; without one, to QAuth's own
    make = pool_user if getattr(idp, "last_client", None) else make_user
    user = await make(idp, email, must_change_password=False)
    if verified:  # what the central instance vouches for in its ID tokens
        async with idp.factory() as s:
            await idp.q.recovery.admin_mark_verified(s, user.id)
    r = await idp.post(
        "/auth/login",
        json={"email": email, "password": PW, "client_id": getattr(idp, "last_client", None)},
    )
    assert r.status_code == 200, r.text
    return user


def location(response: httpx.Response) -> tuple[str, dict[str, str]]:
    parts = urlsplit(response.headers["location"])
    return f"{parts.scheme}://{parts.netloc}{parts.path}", {
        k: v[0] for k, v in parse_qs(parts.query).items()
    }


async def get_code(idp, client_id: str, **kw: str) -> str:  # type: ignore[no-untyped-def]
    r = await idp.get("/auth/oidc/authorize", params=authorize_params(client_id, **kw))
    assert r.status_code == 302, r.text
    url, query = location(r)
    assert url == REDIRECT and query["state"] == "st-1"
    return query["code"]


async def token(idp, client, secret, code, **kw):  # type: ignore[no-untyped-def]
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT,
        "code_verifier": VERIFIER,
        **kw,
    }
    if secret is not None and "client_secret" not in kw:
        form["client_secret"] = secret
    form["client_id"] = client.client_id
    return await idp.post("/auth/oidc/token", data=form)


def issuer_for(realm_id):  # type: ignore[no-untyped-def]
    """The issuer a pool's tokens carry (QAuth's own pool uses the plain one)."""
    from qauth.models import INSTANCE_REALM_ID

    return ISSUER if realm_id == INSTANCE_REALM_ID else f"{ISSUER}/realms/{realm_id}"


def verify_id_token(idp, token_str: str, client_id: str) -> dict:  # type: ignore[no-untyped-def,type-arg]
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    kid = jwt.get_unverified_header(token_str)["kid"]
    realm_id = idp.q.keys._kid_realm[kid]  # the pool whose key signed it
    key = idp.q.keys._rings[realm_id].keys[kid].public_key()
    assert isinstance(key, Ed25519PublicKey)
    return jwt.decode(
        token_str,
        key,
        algorithms=["EdDSA"],
        audience=client_id,
        issuer=issuer_for(realm_id),  # each pool is its own issuer
        options={"verify_exp": False, "verify_iat": False},
    )


# ---- off by default, discovery ----


async def test_provider_mode_is_off_unless_enabled(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        for method, path in (
            ("GET", "/auth/oidc/.well-known/openid-configuration"),
            ("GET", "/auth/oidc/authorize"),
            ("POST", "/auth/oidc/token"),
            ("GET", "/auth/oidc/userinfo"),
        ):
            r = await c.request(method, path)
            assert r.status_code in (404, 401) and "access_token" not in r.text
    async with session_factory() as s:
        with pytest.raises(AuthError) as err:
            await q.oidc.create_client(s, name="x", redirect_uris=[REDIRECT])
        assert err.value.code == "not_available"


async def test_discovery_describes_the_endpoints(idp) -> None:  # type: ignore[no-untyped-def]
    doc = (await idp.get("/auth/oidc/.well-known/openid-configuration")).json()
    assert (
        doc["issuer"] == ISSUER
        and doc["authorization_endpoint"] == f"{ISSUER_HOST}/auth/oidc/authorize"
    )
    assert (
        doc["token_endpoint"].endswith("/auth/oidc/token")
        and doc["jwks_uri"] == f"{ISSUER_HOST}/auth/jwks"
    )
    assert doc["id_token_signing_alg_values_supported"] == ["EdDSA"] and doc[
        "code_challenge_methods_supported"
    ] == ["S256"]
    assert (
        doc["response_types_supported"] == ["code"] and doc["backchannel_logout_supported"] is True
    )


# ---- registering products ----


async def test_client_registration_and_validation(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    assert client.client_id.startswith("c_") and secret and len(secret) >= 40
    assert client.secret_hash != secret and secret not in str(
        client.__dict__
    )  # only a hash is stored
    pub, none = await register(idp, name="Mobile", public=True)
    assert none is None and pub.secret_hash is None
    async with idp.factory() as s:
        for kwargs, code in (
            ({"name": " ", "redirect_uris": [REDIRECT]}, "invalid_client_settings"),
            ({"name": "x", "redirect_uris": []}, "invalid_client_settings"),
            (
                {"name": "x", "redirect_uris": ["http://shop.example.com/cb"]},
                "invalid_redirect_uri",
            ),
            (
                {"name": "x", "redirect_uris": ["https://shop.example.com/*"]},
                "invalid_redirect_uri",
            ),
            (
                {"name": "x", "redirect_uris": ["https://shop.example.com/cb#frag"]},
                "invalid_redirect_uri",
            ),
            (
                {"name": "x", "redirect_uris": ["https://u:p@shop.example.com/cb"]},
                "invalid_redirect_uri",
            ),
            ({"name": "x", "redirect_uris": [REDIRECT], "scopes": ["email"]}, "invalid_scope"),
            (
                {"name": "x", "redirect_uris": [REDIRECT], "scopes": ["openid", "admin"]},
                "invalid_scope",
            ),
        ):
            with pytest.raises(AuthError) as err:
                await idp.q.oidc.create_client(s, **kwargs)
            assert err.value.code == code, kwargs
        await idp.q.oidc.create_client(
            s, name="Dev", redirect_uris=["http://localhost:3000/cb"]
        )  # local development is fine


async def test_a_client_can_be_rotated_disabled_and_deleted(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    async with idp.factory() as s:
        _, new_secret = await idp.q.oidc.update_client(s, client.client_id, rotate_secret=True)
        assert new_secret and new_secret != secret
        await idp.q.oidc.update_client(s, client.client_id, enabled=False)
        pub, _ = await idp.q.oidc.create_client(
            s, name="Pub", redirect_uris=[REDIRECT], public=True
        )
        with pytest.raises(Conflict):
            await idp.q.oidc.update_client(s, pub.client_id, rotate_secret=True)
        await idp.q.oidc.delete_client(s, client.client_id)
        with pytest.raises(NotFound):
            await idp.q.oidc.delete_client(s, client.client_id)


# ---- the sign-in flow ----


async def test_the_whole_flow_gives_a_verifiable_id_token_with_roles(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    user = await sign_in_here(idp)
    async with idp.factory() as s:
        scope = __import__("qauth").Scope
        await idp.q.rbac.assign(s, user.id, "member", scope("workspace", "w1"))  # elsewhere
        await idp.q.rbac.assign(s, user.id, "viewer", scope("project", client.client_id))
    code = await get_code(idp, client.client_id)
    r = await token(idp, client, secret, code)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["token_type"] == "Bearer" and body["scope"] == "openid email roles"
    claims = verify_id_token(idp, body["id_token"], client.client_id)
    assert (
        claims["sub"] == str(user.id)
        and claims["iss"] == issuer_for(client.realm_id)
        and claims["aud"] == client.client_id
    )
    assert (
        claims["nonce"] == "no-1"
        and claims["email"] == "ann@example.com"
        and claims["email_verified"] is False
    )
    # only what the person holds in this project; the role they hold elsewhere is not shared
    assert claims["roles"] == [
        {"role": "viewer", "scope_type": "project", "scope_id": client.client_id}
    ]
    assert (
        claims["sid"] and claims["auth_time"] and "name" not in claims
    )  # profile was not asked for
    info = await idp.get("/auth/oidc/userinfo", headers=bearer(body["access_token"]))
    assert (
        info.status_code == 200
        and info.json()["email"] == "ann@example.com"
        and info.json()["sub"] == str(user.id)
    )


async def test_basic_authentication_and_public_clients(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    pub, _ = await register(idp, name="Mobile", public=True)
    await sign_in_here(idp)
    basic = {
        "Authorization": "Basic "
        + base64.b64encode(f"{client.client_id}:{secret}".encode()).decode()
    }
    code = await get_code(idp, client.client_id)
    r = await idp.post(
        "/auth/oidc/token",
        headers=basic,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    )
    assert r.status_code == 200
    code2 = await get_code(idp, pub.client_id)  # a public client has no secret, only PKCE
    r2 = await token(idp, pub, None, code2)
    assert r2.status_code == 200


async def test_not_signed_in_goes_to_the_login_page_and_comes_back(idp) -> None:  # type: ignore[no-untyped-def]
    client, _ = await register(idp)
    r = await idp.get("/auth/oidc/authorize", params=authorize_params(client.client_id))
    assert r.status_code == 302
    url, query = location(r)
    assert url == f"{ISSUER_HOST}/login" and query["next"].startswith("/auth/oidc/authorize?")
    assert "client_id=" + client.client_id in query["next"]
    none = await idp.get(
        "/auth/oidc/authorize", params=authorize_params(client.client_id, prompt="none")
    )
    assert (
        location(none)[0] == REDIRECT
        and location(none)[1]["error"] == "login_required"
        and location(none)[1]["state"] == "st-1"
    )


async def test_problems_with_the_client_are_shown_not_redirected(idp) -> None:  # type: ignore[no-untyped-def]
    client, _ = await register(idp)
    await sign_in_here(idp)
    for params in (
        authorize_params("c_unknown"),
        authorize_params(client.client_id, redirect_uri="https://evil.example.com/steal"),
        authorize_params(client.client_id, redirect_uri=REDIRECT + "/"),  # not an exact match
        authorize_params(client.client_id, redirect_uri=None),
    ):
        r = await idp.get("/auth/oidc/authorize", params=params)
        assert (
            r.status_code == 400
            and "location" not in r.headers
            and r.json()["error"] in ("invalid_client", "invalid_request")
        )


async def test_other_problems_go_back_to_the_client_as_errors(idp) -> None:  # type: ignore[no-untyped-def]
    client, _ = await register(idp, scopes=["openid", "email"])
    await sign_in_here(idp)
    cases = {
        "unsupported_response_type": authorize_params(client.client_id, response_type="token"),
        "invalid_request": authorize_params(client.client_id, code_challenge=None),
        "invalid_scope": authorize_params(
            client.client_id, scope="openid roles"
        ),  # not granted to this client
    }
    for expected, params in cases.items():
        r = await idp.get("/auth/oidc/authorize", params=params)
        url, query = location(r)
        assert (
            url == REDIRECT
            and query["error"] == expected
            and query["state"] == "st-1"
            and "code" not in query
        )
    for bad in (
        {"code_challenge_method": "plain"},
        {"code_challenge": "short"},
        {"scope": "email"},
    ):
        r = await idp.get("/auth/oidc/authorize", params=authorize_params(client.client_id, **bad))
        assert "error" in location(r)[1], bad


# ---- everything the token endpoint must refuse ----


async def test_token_endpoint_refusals(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    other, other_secret = await register(idp, name="Other")
    await sign_in_here(idp)

    async def fresh() -> str:
        return await get_code(idp, client.client_id)

    cases = {
        "wrong secret": lambda c: token(idp, client, "not-the-secret", c),
        "no secret": lambda c: token(idp, client, None, c),
        "wrong pkce verifier": lambda c: token(idp, client, secret, c, code_verifier="w" * 64),
        "short verifier": lambda c: token(idp, client, secret, c, code_verifier="short"),
        "another redirect": lambda c: token(
            idp, client, secret, c, redirect_uri="https://shop.example.com/other"
        ),
        "another client's code": lambda c: token(idp, other, other_secret, c),
        "wrong grant type": lambda c: token(idp, client, secret, c, grant_type="password"),
        "garbage code": lambda c: token(idp, client, secret, "garbage"),
    }
    for name, attempt in cases.items():
        r = await attempt(await fresh())
        assert r.status_code in (400, 401) and "id_token" not in r.text, name
        assert r.json()["error"] in ("invalid_client", "invalid_grant", "unsupported_grant_type"), (
            name
        )
    code = await fresh()
    assert (await token(idp, client, secret, code)).status_code == 200
    again = await token(idp, client, secret, code)  # a code is good once
    assert again.status_code == 400 and again.json()["error"] == "invalid_grant"
    assert (
        (await token(idp, client, "x", await fresh()))
        .headers["www-authenticate"]
        .startswith("Basic")
    )


async def test_a_flood_of_bad_token_requests_does_not_flood_the_audit_log(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(
        oidc_provider_enabled=True,
        public_url=ISSUER_HOST,
        login_attempts=1,  # a budget of 6 recorded failures per address and window
    )
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        for _ in range(20):
            r = await c.post(
                "/auth/oidc/token",
                data={"grant_type": "authorization_code", "client_id": "c_x", "code": "y"},
            )
            assert r.status_code in (400, 401)
    async with session_factory() as s:
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "oidc.token_failed")))
            .scalars()
            .all()
        )
    assert len(rows) == 7  # six recorded, one marker, then silence
    assert rows[-1].details["reason"] == "further_failures_not_recorded"


async def test_expired_codes_and_ended_sessions_are_refused(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    await sign_in_here(idp)
    code = await get_code(idp, client.client_id)
    idp.q.clock.advance(seconds=61)
    assert (await token(idp, client, secret, code)).json()["error"] == "invalid_grant"
    code = await get_code(idp, client.client_id)
    await idp.post(
        "/auth/logout", headers={"X-CSRF-Token": idp.cookies.get("qauth_csrf")}
    )  # signs out between the redirect and the exchange
    idp.cookies.clear()
    assert (await token(idp, client, secret, code)).json()["error"] == "invalid_grant"


async def test_a_disabled_client_or_person_gets_nothing(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    user = await sign_in_here(idp)
    code = await get_code(idp, client.client_id)
    async with idp.factory() as s:
        await idp.q.oidc.update_client(s, client.client_id, enabled=False)
    assert (await token(idp, client, secret, code)).json()["error"] == "invalid_client"
    assert (
        await idp.get("/auth/oidc/authorize", params=authorize_params(client.client_id))
    ).status_code == 400
    async with idp.factory() as s:
        await idp.q.oidc.update_client(s, client.client_id, enabled=True)
        await idp.q.accounts.create_user(
            s, email="second-admin@example.com", password=PW, is_admin=True
        ) if user.is_admin else None
        await idp.q.accounts.disable_user(s, user.id)
    idp.cookies.clear()
    assert (
        (await idp.get("/auth/oidc/authorize", params=authorize_params(client.client_id)))
        .headers["location"]
        .startswith(f"{ISSUER_HOST}/login")
    )


async def test_userinfo_needs_the_right_kind_of_token(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    await sign_in_here(idp)
    body = (await token(idp, client, secret, await get_code(idp, client.client_id))).json()
    access = (
        await idp.post(
            "/auth/login",
            json={"email": "ann@example.com", "password": PW, "client_id": idp.last_client},
        )
    ).json()["access_token"]
    for bad in (
        "",
        "garbage",
        access,
        body["id_token"],
    ):  # a normal session token and an ID token are not userinfo tokens
        r = await idp.get("/auth/oidc/userinfo", headers=bearer(bad) if bad else {})
        assert r.status_code == 401 and r.json() == {"error": "invalid_token"}
    assert (
        await idp.post("/auth/oidc/userinfo", headers=bearer(body["access_token"]))
    ).status_code == 200
    assert (
        await idp.get("/auth/me", headers=bearer(body["access_token"]))
    ).status_code == 401  # and it opens nothing else


async def test_userinfo_stops_when_the_session_ends_or_the_membership_goes(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    user = await sign_in_here(idp)
    async with idp.factory() as s:
        await idp.q.projects.update(s, client.client_id, access="members")
        await idp.q.projects.add_member(s, client.client_id, user.id)
    body = (await token(idp, client, secret, await get_code(idp, client.client_id))).json()
    header = bearer(body["access_token"])
    assert (await idp.get("/auth/oidc/userinfo", headers=header)).status_code == 200
    async with idp.factory() as s:
        await idp.q.projects.remove_member(s, client.client_id, user.id)
    assert (await idp.get("/auth/oidc/userinfo", headers=header)).status_code == 401
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, client.client_id, user.id)
    assert (await idp.get("/auth/oidc/userinfo", headers=header)).status_code == 200
    await idp.post("/auth/logout", headers={"X-CSRF-Token": idp.cookies.get("qauth_csrf")})
    assert (await idp.get("/auth/oidc/userinfo", headers=header)).status_code == 401


async def test_profile_and_roles_claims_follow_the_granted_scopes(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    user = await sign_in_here(idp)
    async with idp.factory() as s:
        await idp.q.accounts.update_profile(s, user.id, display_name="Ann Lee")
    body = (
        await token(
            idp, client, secret, await get_code(idp, client.client_id, scope="openid profile")
        )
    ).json()
    claims = verify_id_token(idp, body["id_token"], client.client_id)
    assert claims["name"] == "Ann Lee" and "email" not in claims and "roles" not in claims


# ---- logout reaches the products, and audit ----


async def test_a_logout_here_notifies_products_that_signed_in_through_it(idp) -> None:  # type: ignore[no-untyped-def]
    sent: list[httpx.Request] = []
    idp.q.oidc_http = lambda: httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: (sent.append(r), httpx.Response(200))[1])
    )
    client, secret = await register(idp, backchannel_logout_uri="https://shop.example.com/logout")
    quiet, quiet_secret = await register(idp, name="Quiet")  # no logout address
    await sign_in_here(idp)
    for c, sec in ((client, secret), (quiet, quiet_secret)):
        assert (await token(idp, c, sec, await get_code(idp, c.client_id))).status_code == 200
    async with idp.factory() as s:
        assert len((await s.execute(select(OidcGrant))).scalars().all()) == 2
    me = (
        await idp.post("/auth/refresh", headers={"X-CSRF-Token": idp.cookies.get("qauth_csrf")})
    ).json()["access_token"]
    await idp.post("/auth/logout-all", headers=bearer(me))
    await idp.q.oidc.wait_for_logout_notices()  # delivery runs after the answer
    assert (
        len(sent) == 1 and str(sent[0].url) == "https://shop.example.com/logout"
    )  # only the client that asked
    form = parse_qs(sent[0].content.decode())["logout_token"][0]
    claims = jwt.decode(form, options={"verify_signature": False})
    assert claims["aud"] == client.client_id and claims["iss"] == issuer_for(client.realm_id) and "nonce" not in claims
    assert (
        "http://schemas.openid.net/event/backchannel-logout" in claims["events"]
        and claims["sid"]
        and claims["jti"]
    )
    async with idp.factory() as s:
        events = [r.event for r in (await s.execute(select(AuditLog))).scalars()]
    assert "oidc.logout_sent" in events and "oidc.token_issued" in events


async def test_client_administration_over_http(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    await make_user(idp, "plain@example.com", must_change_password=False)
    plain, admin = await signed_in(idp, "plain@example.com"), await signed_in(idp)
    body = {"name": "Shop", "redirect_uris": [REDIRECT], "scopes": ["openid", "email", "roles"]}
    assert (await idp.get("/auth/admin/oidc-clients", headers=bearer(plain))).status_code == 403
    assert (await idp.post("/auth/admin/oidc-clients", headers=bearer(admin), json=body)).json()[
        "error"
    ]["code"] == "step_up_required"
    await idp.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    made = await idp.post("/auth/admin/oidc-clients", headers=bearer(admin), json=body)
    assert (
        made.status_code == 201 and made.json()["client_secret"] and made.json()["public"] is False
    )
    cid = made.json()["client_id"]
    listed = (await idp.get("/auth/admin/oidc-clients", headers=bearer(admin))).json()
    assert [c["client_id"] for c in listed] == [cid] and listed[0][
        "client_secret"
    ] is None  # never shown again
    rotated = await idp.patch(
        f"/auth/admin/oidc-clients/{cid}", headers=bearer(admin), json={"rotate_secret": True}
    )
    assert rotated.json()["client_secret"] != made.json()["client_secret"]
    bad = await idp.post(
        "/auth/admin/oidc-clients",
        headers=bearer(admin),
        json={**body, "redirect_uris": ["http://evil.example.com/cb"]},
    )
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_redirect_uri"
    assert (
        await idp.delete(f"/auth/admin/oidc-clients/{cid}", headers=bearer(admin))
    ).status_code == 204


# ---- federation: a second qauth signs people in through this one ----


async def test_a_product_that_is_itself_a_qauth_signs_in_through_the_central_one(
    idp, make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """Product Q uses its single-sign-on client against central instance P (the `idp` fixture)."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import StaticPool

    from qauth.migrations import migrate

    shop_engine = create_async_engine(
        "sqlite+aiosqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    await migrate(shop_engine)  # a separate database: the shop knows nobody yet
    shop_factory = async_sessionmaker(shop_engine, expire_on_commit=False)
    shop = make_qauth(public_url="https://shop.example.com", allow_private_idp=True)
    # a product registers at the central instance, with its own callback address
    callback = "https://shop.example.com/auth/sso/central/callback"
    client, secret = await register(idp, name="Shop", redirect_uris=[callback])
    shop.sso.client_factory = lambda: httpx.AsyncClient(
        transport=idp._transport, base_url=ISSUER_HOST
    )
    async with shop_factory() as s:
        await shop.sso.create_provider(
            s,
            slug="central",
            label="Company login",
            issuer=issuer_for(client.realm_id),  # the app's pool is its own issuer
            client_id=client.client_id,
            client_secret=secret,
            scopes="openid email profile roles",
        )
        _, invite = await shop.invitations.create(s, role="member")
        url, state_cookie = await shop.sso.begin_login(s, "central", invite=invite)
    await sign_in_here(idp, verified=True)  # the person signs in at the central instance
    r = await idp.get(
        url.replace(ISSUER_HOST, "")
    )  # the browser follows the redirect to the central authorize step
    back_url, query = location(r)
    assert back_url == callback
    async with shop_factory() as s:
        try:
            result = await shop.sso.handle_callback(
                s, "central", code=query["code"], state=query["state"], state_cookie=state_cookie
            )
        except AuthError:
            row = (
                (
                    await s.execute(
                        select(AuditLog)
                        .where(AuditLog.event == "auth.sso_failed")
                        .order_by(AuditLog.id.desc())
                    )
                )
                .scalars()
                .first()
            )
            pytest.fail(f"the shop refused the sign-in: {row.details if row else 'no audit row'}")
        principal = await shop.sessions.authenticate(s, result.tokens.access_token)
        assert (
            principal.email == "ann@example.com"
        )  # the shop now has its own account and session for her
        again_url, again_cookie = await shop.sso.begin_login(s, "central")
    r2 = await idp.get(again_url.replace(ISSUER_HOST, ""))
    _, query2 = location(r2)
    async with shop_factory() as s:
        second = await shop.sso.handle_callback(
            s, "central", code=query2["code"], state=query2["state"], state_cookie=again_cookie
        )
        assert (
            await shop.sessions.authenticate(s, second.tokens.access_token)
        ).user_id == principal.user_id  # same person, no invitation needed


async def test_signing_out_at_the_central_instance_ends_the_shops_session(idp, make_qauth) -> None:  # type: ignore[no-untyped-def]
    """The whole loop: sign in through the central instance, sign out there, the shop's session ends."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import StaticPool

    from qauth.migrations import migrate

    engine = create_async_engine(
        "sqlite+aiosqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    await migrate(engine)
    shop_factory = async_sessionmaker(engine, expire_on_commit=False)
    shop = make_qauth(public_url="https://shop.example.com", allow_private_idp=True)
    callback = "https://shop.example.com/auth/sso/central/callback"
    sent: list[httpx.Request] = []
    idp.q.oidc_http = lambda: httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: (sent.append(r), httpx.Response(200))[1])
    )
    client, secret = await register(
        idp,
        name="Shop",
        redirect_uris=[callback],
        backchannel_logout_uri="https://shop.example.com/auth/sso/central/backchannel-logout",
    )
    shop.sso.client_factory = lambda: httpx.AsyncClient(
        transport=idp._transport, base_url=ISSUER_HOST
    )
    async with shop_factory() as s:
        await shop.sso.create_provider(
            s,
            slug="central",
            label="Company",
            issuer=issuer_for(client.realm_id),
            client_id=client.client_id,
            client_secret=secret,
            scopes="openid email",
        )
        _, invite = await shop.invitations.create(s)
        url, state_cookie = await shop.sso.begin_login(s, "central", invite=invite)
    await sign_in_here(idp, verified=True)
    _, query = location(await idp.get(url.replace(ISSUER_HOST, "")))
    async with shop_factory() as s:
        result = await shop.sso.handle_callback(
            s, "central", code=query["code"], state=query["state"], state_cookie=state_cookie
        )
        await shop.sessions.authenticate(s, result.tokens.access_token)  # the shop session is alive

    me = (
        await idp.post("/auth/refresh", headers={"X-CSRF-Token": idp.cookies.get("qauth_csrf")})
    ).json()["access_token"]
    await idp.post(
        "/auth/logout-all", headers=bearer(me)
    )  # the person signs out at the central instance
    await idp.q.oidc.wait_for_logout_notices()
    assert len(sent) == 1
    logout_token = parse_qs(sent[0].content.decode())["logout_token"][0]
    async with shop_factory() as s:
        assert (
            await shop.sso.backchannel_logout(s, "central", logout_token) == 1
        )  # the shop honors it
        from qauth.errors import InvalidToken

        with pytest.raises(InvalidToken):
            await shop.sessions.authenticate(s, result.tokens.access_token)
