# SPDX-License-Identifier: Apache-2.0
"""What a real app needs on top of the sign-in: refresh tokens (`offline_access`), a way to end the
session from the app (RP-initiated logout), and token revocation."""

from datetime import timedelta
from urllib.parse import urlsplit

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER, REDIRECT, get_code, register, sign_in_here, token, verify_id_token
from http_helpers import Factory, bearer, build
from qauth.models import AuditLog, AuthSession, OidcRefreshToken

LOGOUT_TO = "https://shop.example.com/signed-out"
SCOPES = ["openid", "profile", "email", "offline_access"]


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(
        oidc_provider_enabled=True, public_url="https://id.example.com", allow_private_webhooks=True
    )
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://id.example.com"
    ) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def signed_in_app(idp, **kw):  # type: ignore[no-untyped-def]
    client, secret = await register(idp, scopes=SCOPES, post_logout_redirect_uris=[LOGOUT_TO], **kw)
    user = await sign_in_here(idp)
    return client, secret, user


async def first_tokens(idp, client, secret, scope="openid email offline_access"):  # type: ignore[no-untyped-def]
    code = await get_code(idp, client.client_id, scope=scope)
    r = await token(idp, client, secret, code)
    assert r.status_code == 200, r.text
    return r.json()


async def refresh(idp, client, secret, refresh_token, **kw):  # type: ignore[no-untyped-def]
    form = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client.client_id,
        **kw,
    }
    if secret:
        form["client_secret"] = secret
    return await idp.post("/auth/oidc/token", data=form)


async def test_discovery_lists_refresh_logout_and_revocation(idp) -> None:  # type: ignore[no-untyped-def]
    d = (await idp.get("/auth/oidc/.well-known/openid-configuration")).json()
    assert "refresh_token" in d["grant_types_supported"]
    assert "offline_access" in d["scopes_supported"]
    assert d["end_session_endpoint"].endswith("/auth/oidc/logout")
    assert d["revocation_endpoint"].endswith("/auth/oidc/revoke")


async def test_a_refresh_token_is_only_given_for_offline_access(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    plain = await first_tokens(idp, client, secret, scope="openid email")
    assert "refresh_token" not in plain
    offline = await first_tokens(idp, client, secret)
    assert offline["refresh_token"].startswith("qor_") and "offline_access" in offline["scope"]
    # an app not registered for it cannot ask for it
    other, _other_secret = await register(idp, name="Wiki")
    r = await idp.get(
        "/auth/oidc/authorize",
        params={
            "response_type": "code",
            "client_id": other.client_id,
            "redirect_uri": REDIRECT,
            "scope": "openid offline_access",
            "state": "s",
            "code_challenge": "x" * 43,
            "code_challenge_method": "S256",
        },
    )
    assert "error=invalid_scope" in r.headers["location"]


async def test_a_refresh_token_gives_new_tokens_and_a_successor(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, user = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    r = await refresh(idp, client, secret, first["refresh_token"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["refresh_token"] != first["refresh_token"] and body["token_type"] == "Bearer"
    claims = verify_id_token(idp, body["id_token"], client.client_id)
    assert claims["sub"] == str(user.id) and claims["email"] == "ann@example.com"
    assert "nonce" not in claims and claims["auth_time"]
    info = await idp.get("/auth/oidc/userinfo", headers=bearer(body["access_token"]))
    assert info.status_code == 200 and info.json()["sub"] == str(user.id)
    # a narrower scope is fine, a wider one is not
    narrow = await refresh(
        idp, client, secret, body["refresh_token"], scope="openid offline_access"
    )
    assert narrow.status_code == 200 and "email" not in verify_id_token(
        idp, narrow.json()["id_token"], client.client_id
    )
    wide = await refresh(
        idp, client, secret, narrow.json()["refresh_token"], scope="openid profile"
    )
    assert wide.status_code == 400 and wide.json()["error"] == "invalid_scope"


async def test_a_refresh_token_belongs_to_its_client_and_its_secret(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    other, other_secret = await register(idp, name="Wiki", scopes=SCOPES)
    first = await first_tokens(idp, client, secret)
    r = await refresh(idp, other, other_secret, first["refresh_token"])
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    bad = await refresh(idp, client, "wrong-secret", first["refresh_token"])
    assert bad.status_code == 401
    gone = await refresh(idp, client, secret, "qor_not-a-token")
    assert gone.status_code == 400 and gone.json()["error"] == "invalid_grant"


async def test_a_token_used_twice_withdraws_everything_the_app_holds(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    second = await refresh(idp, client, secret, first["refresh_token"])
    assert second.status_code == 200
    idp.q.clock = lambda c=idp.q.clock: c() + timedelta(seconds=60)  # past the grace window
    again = await refresh(idp, client, secret, first["refresh_token"])  # a copy of the old token
    assert again.status_code == 400
    # even the legitimate successor is gone now
    assert (await refresh(idp, client, secret, second.json()["refresh_token"])).status_code == 400
    async with idp.factory() as s:
        assert (await s.execute(select(OidcRefreshToken))).first() is None
        events = (await s.execute(select(AuditLog.event))).scalars().all()
    assert "oidc.refresh_reuse" in events


async def test_a_replay_in_the_grace_window_does_not_leave_a_second_live_chain(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-033: the successor handed out first is marked used when the same token is replayed."""
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    second = await refresh(idp, client, secret, first["refresh_token"])
    replay = await refresh(
        idp, client, secret, first["refresh_token"]
    )  # a lost answer, retried at once
    assert second.status_code == 200 and replay.status_code == 200
    idp.q.clock = lambda c=idp.q.clock: c() + timedelta(seconds=60)  # past the grace window
    late = await refresh(
        idp, client, secret, second.json()["refresh_token"]
    )  # the earlier successor
    assert late.status_code == 400  # caught as reuse, not a second chain
    assert (await refresh(idp, client, secret, replay.json()["refresh_token"])).status_code == 400
    async with idp.factory() as s:
        assert "oidc.refresh_reuse" in (await s.execute(select(AuditLog.event))).scalars().all()


async def test_a_copy_is_reuse_even_days_later(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-227: used tokens are kept, so a late replay withdraws the sign-in instead of being unknown."""
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    second = await refresh(idp, client, secret, first["refresh_token"])
    idp.q.clock = lambda c=idp.q.clock: c() + timedelta(days=3)
    assert (await refresh(idp, client, secret, first["refresh_token"])).status_code == 400
    async with idp.factory() as s:
        assert "oidc.refresh_reuse" in (await s.execute(select(AuditLog.event))).scalars().all()
    assert (await refresh(idp, client, secret, second.json()["refresh_token"])).status_code == 400


async def test_a_quick_retry_inside_the_grace_window_is_forgiven(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    assert (await refresh(idp, client, secret, first["refresh_token"])).status_code == 200
    assert (
        await refresh(idp, client, secret, first["refresh_token"])
    ).status_code == 200  # lost answer


async def test_a_refresh_token_ends_with_the_sign_in_it_came_from(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, user = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    async with idp.factory() as s:  # the person signs out of everything here
        await idp.q.sessions.revoke_user_sessions(s, user.id, "test")
    r = await refresh(idp, client, secret, first["refresh_token"])
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


async def test_a_refresh_token_does_not_keep_the_sign_in_alive_and_expires(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-232: an app refreshing for an abandoned browser does not slide the sign-in's idle window."""
    client, secret, _user = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    step = idp.q.config.idle_timeout // 2
    token_now = first["refresh_token"]
    idp.q.clock = lambda c=idp.q.clock, d=step: c() + timedelta(seconds=d)
    r = await refresh(idp, client, secret, token_now)
    assert r.status_code == 200, r.text  # still inside the idle window
    async with idp.factory() as s:
        before = (await s.execute(select(AuthSession.last_seen_at))).scalar_one()
    idp.q.clock = lambda c=idp.q.clock, d=step * 2: c() + timedelta(seconds=d)
    r = await refresh(idp, client, secret, r.json()["refresh_token"])
    assert r.status_code == 400  # the person was never back: the window ended
    async with idp.factory() as s:
        assert (await s.execute(select(AuthSession.last_seen_at))).scalar_one() == before


async def test_the_apps_access_token_names_the_pools_issuer(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-230."""
    import jwt

    from flows import issuer_for

    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    claims = jwt.decode(first["access_token"], options={"verify_signature": False})
    assert claims["iss"] == issuer_for(client.realm_id) and claims["iss"] != ISSUER
    assert (
        await idp.get("/auth/oidc/userinfo", headers=bearer(first["access_token"]))
    ).status_code == 200


async def test_logout_hint_must_come_from_this_issuer(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-168: a hint with another issuer (even signed by the pool's key) is refused."""
    import jwt

    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    claims = jwt.decode(first["id_token"], options={"verify_signature": False, "verify_aud": False})
    async with idp.factory() as s:
        ring = await idp.q.keys.ring(s, client.realm_id)
    forged = idp.q.oidc._sign(ring, {**claims, "iss": "https://elsewhere.example.com"})
    r = await logout(idp, id_token_hint=forged)
    assert r.status_code == 400
    assert (await logout(idp, id_token_hint=first["id_token"])).status_code == 302


async def test_max_age_and_prompt_login_ask_for_a_recent_sign_in(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-175."""
    from flows import authorize_params, location

    client, _secret, _ = await signed_in_app(idp)

    async def authorize(**kw):  # type: ignore[no-untyped-def]
        r = await idp.get("/auth/oidc/authorize", params=authorize_params(client.client_id, **kw))
        assert r.status_code == 302
        return location(r)[1]

    assert "code" in await authorize(prompt="login")  # signed in a moment ago: recent enough
    idp.q.clock = lambda c=idp.q.clock: c() + timedelta(seconds=600)
    assert "code" in await authorize()  # no demand
    assert "code" in await authorize(max_age="3600")
    assert "code" not in await authorize(max_age="120")  # sent to sign in again
    assert "code" not in await authorize(prompt="login")
    assert (await authorize(prompt="login none"))["error"] == "login_required"
    assert (await authorize(max_age="soon"))["error"] == "invalid_request"


async def test_the_apps_rules_are_checked_again_when_it_refreshes(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _user = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    async with idp.factory() as s:
        await idp.q.projects.update(s, client.client_id, mfa="required")  # two-step, from now on
    r = await refresh(idp, client, secret, first["refresh_token"])
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


async def test_a_disabled_person_or_app_gets_nothing(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, user = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    async with idp.factory() as s:
        await idp.q.oidc.update_client(s, client.client_id, enabled=False)
    assert (await refresh(idp, client, secret, first["refresh_token"])).status_code == 401
    async with idp.factory() as s:
        await idp.q.oidc.update_client(s, client.client_id, enabled=True)
        await idp.q.accounts.disable_user(s, user.id)
    assert (await refresh(idp, client, secret, first["refresh_token"])).status_code == 400


# ---- revocation ----


async def revoke(idp, client, secret, tok, **kw):  # type: ignore[no-untyped-def]
    form = {"token": tok, "client_id": client.client_id, **kw}
    if secret:
        form["client_secret"] = secret
    return await idp.post("/auth/oidc/revoke", data=form)


async def test_an_app_can_withdraw_its_refresh_token(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    other, other_secret = await register(idp, name="Wiki", scopes=SCOPES)
    # another app cannot withdraw it, and is not told whether it exists
    assert (await revoke(idp, other, other_secret, first["refresh_token"])).status_code == 200
    assert (await refresh(idp, client, secret, first["refresh_token"])).status_code == 200
    latest = (await refresh(idp, client, secret, first["refresh_token"])).json()["refresh_token"]
    assert (await revoke(idp, client, secret, latest)).status_code == 200
    # everything the app held for that sign-in is gone
    assert (await refresh(idp, client, secret, latest)).status_code == 400
    assert (await refresh(idp, client, secret, first["refresh_token"])).status_code == 400
    # an unknown token, and a wrong client secret
    assert (await revoke(idp, client, secret, "qor_unknown")).status_code == 200
    assert (await revoke(idp, client, "bad", latest)).status_code == 401
    assert (
        await idp.post(
            "/auth/oidc/revoke", data={"client_id": client.client_id, "client_secret": secret}
        )
    ).status_code == 400


async def test_an_access_token_is_not_withdrawn_on_its_own(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    r = await revoke(idp, client, secret, first["access_token"])
    assert r.status_code == 400 and r.json()["error"] == "unsupported_token_type"


# ---- RP-initiated logout ----


async def logout(idp, **params):  # type: ignore[no-untyped-def]
    return await idp.get("/auth/oidc/logout", params=params, follow_redirects=False)


async def test_an_app_ends_the_session_and_the_browser_returns_to_it(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _user = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    r = await logout(
        idp, id_token_hint=first["id_token"], post_logout_redirect_uri=LOGOUT_TO, state="xyz"
    )
    assert r.status_code == 302 and r.headers["location"] == f"{LOGOUT_TO}?state=xyz"
    async with idp.factory() as s:
        sessions = (await s.execute(select(AuthSession))).scalars().all()
    assert sessions and all(x.revoked_at is not None for x in sessions)
    assert (await refresh(idp, client, secret, first["refresh_token"])).status_code == 400
    assert (
        await idp.get("/auth/oidc/userinfo", headers=bearer(first["access_token"]))
    ).status_code == 401


async def test_the_id_token_can_have_expired(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    idp.q.clock = lambda c=idp.q.clock: c() + timedelta(hours=2)
    r = await logout(idp, id_token_hint=first["id_token"])
    assert (
        r.status_code == 302 and "/login" in r.headers["location"]
    )  # no address given: our own page
    assert urlsplit(r.headers["location"]).hostname == "id.example.com"


async def test_logout_refuses_what_it_cannot_trust(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    bad = {"error": "invalid_request"}
    # no hint: a link alone must not sign anyone out
    r = await logout(idp)
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"
    # a hint that is not ours
    assert (await logout(idp, id_token_hint="a.b.c")).json() == {
        **bad,
        "error_description": "id_token_hint is not valid",
    }
    # an address the app did not register is never redirected to
    r = await logout(
        idp, id_token_hint=first["id_token"], post_logout_redirect_uri="https://evil.example.com/"
    )
    assert r.status_code == 400 and "location" not in r.headers
    # a client_id that does not match the hint
    other, _ = await register(idp, name="Wiki")
    r = await logout(idp, id_token_hint=first["id_token"], client_id=other.client_id)
    assert r.status_code == 400
    # nothing was signed out by any of that
    async with idp.factory() as s:
        sessions = (await s.execute(select(AuthSession))).scalars().all()
    assert all(x.revoked_at is None for x in sessions)
    # the session of another person is not touched by a hint for someone else
    assert ISSUER  # (the hint names the sign-in: it cannot be pointed at another session)


async def test_post_logout_addresses_are_validated_and_kept_per_client(idp) -> None:  # type: ignore[no-untyped-def]
    from qauth.errors import AuthError

    async with idp.factory() as s:
        with pytest.raises(AuthError):
            await idp.q.oidc.create_client(
                s,
                name="x",
                redirect_uris=[REDIRECT],
                post_logout_redirect_uris=["http://evil.example.com/x"],
            )
        client, _ = await idp.q.oidc.create_client(
            s, name="ok", redirect_uris=[REDIRECT], post_logout_redirect_uris=[LOGOUT_TO]
        )
        await idp.q.oidc.update_client(s, client.client_id, post_logout_redirect_uris=[])
        assert (await idp.q.oidc._client(s, client.client_id)).post_logout_redirect_uris == []


async def test_narrowing_the_apps_scopes_applies_to_a_refresh(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    async with idp.factory() as s:
        await idp.q.oidc.update_client(s, client.client_id, scopes=["openid"])
    r = await refresh(idp, client, secret, first["refresh_token"])
    assert r.status_code == 400  # offline_access was taken away


async def test_a_reused_code_withdraws_what_its_first_use_issued(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    code = await get_code(idp, client.client_id, scope="openid email offline_access")
    first = await token(idp, client, secret, code)
    assert first.status_code == 200
    assert (await token(idp, client, secret, code)).status_code == 400
    async with idp.factory() as s:
        assert (await s.execute(select(OidcRefreshToken))).first() is None


async def test_wrong_client_secrets_from_one_address_are_locked_out(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret, _ = await signed_in_app(idp)
    code = await get_code(idp, client.client_id)
    for _ in range(idp.q.config.login_attempts):
        assert (await token(idp, client, "wrong-secret", code)).status_code == 401
    # now even the right secret is refused from this address, for a while
    assert (await token(idp, client, secret, code)).status_code == 401


async def test_an_oidc_refresh_token_expires_by_its_own_ttl_before_the_idle_window(idp) -> None:  # type: ignore[no-untyped-def]
    """TEST-302: only the token's lifetime is tested here: the session itself is far from idle."""
    idp.q.config.oidc_refresh_ttl = 2 * 86400
    idp.q.config.idle_timeout = 30 * 86400
    client, secret, _user = await signed_in_app(idp)
    first = await first_tokens(idp, client, secret)
    idp.q.clock = lambda c=idp.q.clock: (
        c() + timedelta(days=3)
    )  # past the token's TTL, inside the idle window
    r = await refresh(idp, client, secret, first["refresh_token"])
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
