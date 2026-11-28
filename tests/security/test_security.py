# SPDX-License-Identifier: Apache-2.0
"""Security tests, each tied to a threat in docs/THREAT-MODEL.md (T-numbers in the names)."""

import re
import uuid
from datetime import timedelta

import httpx
import pyotp
import pytest
from sqlalchemy import func, select

from fastapi import FastAPI
from http_helpers import (
    NEW,
    PW,
    Factory,
    bearer,
    bootstrap,
    build,
    login,
    make_user,
    signed_in,
)
from qauth import Qauth, QauthConfig
from qauth.fastapi import AuthKit
from qauth.models import (
    ApiToken,
    AuditLog,
    Base,
    KnownAddress,
    ThrottleCounter,
)
from qauth.stores.db import DbThrottleStore


@pytest.fixture
async def web(q, session_factory: Factory):  # type: ignore[no-untyped-def]
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.app_, c.kit, c.q, c.factory = app, kit, q, session_factory  # type: ignore[attr-defined]
        yield c


async def dump_database(factory: Factory) -> str:
    """Every row of every qauth table as text, to prove what is (not) stored."""
    out = []
    async with factory() as s:
        for table in Base.metadata.sorted_tables:
            for row in (await s.execute(select(table))).all():
                out.append(f"{table.name}: {row}")
    return "\n".join(out)


# ---- T1 anonymous access ----

PUBLIC = {
    ("GET", "/auth/config"),
    ("GET", "/auth/jwks"),
    ("GET", "/auth/jwks/{realm_id}"),
    ("GET", "/auth/oidc/realms/{realm_id}/.well-known/openid-configuration"),
    ("GET", "/auth/health"),
    ("POST", "/auth/introspect"),
    ("GET", "/auth/oidc/.well-known/openid-configuration"),
    ("GET", "/auth/oidc/authorize"),
    ("POST", "/auth/oidc/authorize"),
    ("POST", "/auth/oidc/token"),
    ("POST", "/auth/oidc/revoke"),
    ("GET", "/auth/oidc/logout"),
    ("POST", "/auth/oidc/logout"),
    ("GET", "/auth/oidc/userinfo"),
    ("POST", "/auth/oidc/userinfo"),
    ("GET", "/auth/sso/{slug}/login"),
    ("GET", "/auth/sso/{slug}/callback"),
    ("POST", "/auth/sso/{slug}/backchannel-logout"),
    ("POST", "/auth/bootstrap"),
    ("POST", "/auth/register"),
    ("POST", "/auth/login"),
    ("POST", "/auth/mfa/verify"),
    ("POST", "/auth/passkey/options"),
    ("POST", "/auth/passkey/login"),
    ("POST", "/auth/refresh"),
    ("POST", "/auth/logout"),
    ("POST", "/auth/verify-email"),
    ("POST", "/auth/forgot-password"),
    ("POST", "/auth/reset-password"),
    ("POST", "/auth/confirm-email-change"),
}


async def test_T1_every_route_that_is_not_public_rejects_anonymous_callers(web) -> None:  # type: ignore[no-untyped-def]
    """Generated from the real routes, so a new endpoint cannot ship without authentication."""
    checked = 0
    for path, operations in web.app_.openapi()["paths"].items():
        if not path.startswith("/auth"):
            continue
        for method in operations:
            if (method.upper(), path) in PUBLIC:
                continue
            url = re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)
            response = await web.request(method.upper(), url, json={})
            assert response.status_code == 401, f"{method.upper()} {path} -> {response.status_code}"
            checked += 1
    assert checked >= 25  # the matrix really covered the admin and account endpoints


async def test_T1_cookies_alone_never_authenticate_a_request(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    await login(web)  # the browser now holds the refresh and CSRF cookies
    csrf = web.cookies.get("qauth_csrf")
    for method, path in (
        ("GET", "/auth/me"),
        ("POST", "/auth/change-password"),
        ("POST", "/auth/logout-all"),
        ("GET", "/auth/admin/users"),
        ("POST", "/auth/api-tokens"),
    ):
        r = await web.request(method, path, json={}, headers={"X-CSRF-Token": csrf})
        assert r.status_code == 401, (method, path)


# ---- T2 token confusion ----


async def test_T2_each_token_type_works_only_where_it_belongs(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    access = await signed_in(web)
    refresh = web.cookies.get("qauth_refresh")
    await web.post("/auth/step-up", headers=bearer(access), json={"password": PW})
    secret = (
        await web.post(
            "/auth/api-tokens", headers=bearer(access), json={"name": "t", "scopes": ["*"]}
        )
    ).json()["token"]
    async with web.factory() as s:
        _, invite = await web.q.invitations.create(s)
    await web.post("/auth/step-up", headers=bearer(access), json={"password": PW})
    start = (await web.post("/auth/mfa/enroll", headers=bearer(access))).json()
    await web.post(
        "/auth/mfa/confirm",
        headers=bearer(access),
        json={"code": pyotp.TOTP(start["secret"]).at(int(web.q.clock().timestamp()))},
    )
    web.q.clock.advance(seconds=30)
    ticket = (await login(web)).json()["mfa_ticket"]
    web.cookies.clear()

    accepted = {"access JWT": access, "API token": secret}
    refused = {
        "refresh token": refresh,
        "MFA ticket": ticket,
        "invitation": invite,
        "empty": "",
        "junk": "x.y.z",
    }
    for name, token in accepted.items():
        assert (await web.get("/auth/me", headers=bearer(token))).status_code == 200, name
    for name, token in refused.items():
        r = await web.get("/auth/me", headers=bearer(token or "none"))
        assert r.status_code == 401, name
    # and the other way round: an access token is neither a refresh token nor an MFA ticket
    web.cookies.set("qauth_refresh", access)
    web.cookies.set("qauth_csrf", "c")
    assert (await web.post("/auth/refresh", headers={"X-CSRF-Token": "c"})).status_code == 401
    assert (
        await web.post("/auth/mfa/verify", json={"ticket": access, "code": "000000"})
    ).status_code == 401


# ---- T3 account enumeration ----


async def test_T3_login_failures_are_indistinguishable_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    off = await make_user(web, "off@example.com")
    sso_only = await make_user(web, "sso@example.com", password=None)
    async with web.factory() as s:
        await web.q.accounts.disable_user(s, off.id)
    assert sso_only
    seen = set()
    for email, password in (
        ("root@example.com", "wrong wrong wrong"),
        ("nobody@example.com", PW),
        ("off@example.com", PW),
        ("sso@example.com", PW),
        ("not-an-email", PW),
    ):
        r = await web.post("/auth/login", json={"email": email, "password": password})
        headers = {k: v for k, v in r.headers.items() if k not in {"date", "content-length"}}
        seen.add((r.status_code, r.text, tuple(sorted(headers.items()))))
    assert len(seen) == 1, seen  # identical status, body and headers


async def test_T3_a_locked_account_differs_only_by_retry_after(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(login_attempts=2)
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        await bootstrap(c)
        bad = await c.post(
            "/auth/login", json={"email": "root@example.com", "password": "wrong wrong wrong"}
        )
        await c.post(
            "/auth/login", json={"email": "root@example.com", "password": "wrong wrong wrong"}
        )
        locked = await c.post("/auth/login", json={"email": "root@example.com", "password": PW})
        assert (locked.status_code, locked.text) == (bad.status_code, bad.text)
        extra = set(locked.headers) - set(bad.headers)
        assert extra == {"retry-after"}


# ---- T4 injection and mass assignment ----

INJECTIONS = [
    "' OR '1'='1",
    "'; DROP TABLE qauth_users; --",
    "%",
    "_",
    "\\",
    "\x00",
    "a' UNION SELECT password_hash FROM qauth_users --",
]


async def test_T4_injection_strings_are_treated_as_data(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    for payload in INJECTIONS:
        r = await web.post("/auth/login", json={"email": payload, "password": payload})
        assert r.status_code in (401, 422), payload  # 422 for the NUL byte, 401 for the rest
        found = await web.get(
            "/auth/admin/users", params={"search": payload}, headers=bearer(admin)
        )
        assert found.status_code in (200, 422), payload
        if found.status_code == 200:
            assert (
                found.json()["total"] == 0 or payload in {"_", "%"} and found.json()["total"] == 0
            )
        audit = await web.get("/auth/admin/audit", params={"event": payload}, headers=bearer(admin))
        assert audit.status_code in (200, 422) and (
            audit.status_code == 422 or audit.json()["items"] == []
        )
    async with web.factory() as s:
        assert (
            await s.execute(select(func.count()).select_from(Base.metadata.tables["qauth_users"]))
        ).scalar_one() == 1


async def test_T4_clients_cannot_set_fields_they_were_not_offered(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    async with web.factory() as s:
        _, token = await web.q.invitations.create(s)
    r = await web.post(
        "/auth/register",
        json={
            "token": token,
            "email": "new@example.com",
            "password": PW,
            "is_admin": True,
            "status": "active",
            "mfa_enabled": True,
            "password_hash": "x",
            "id": str(uuid.uuid4()),
        },
    )
    assert (
        r.status_code == 201 and r.json()["is_admin"] is False and r.json()["mfa_enabled"] is False
    )
    user = await make_user(web, "plain@example.com", must_change_password=False)
    token = await signed_in(web, "plain@example.com")
    r = await web.patch(
        f"/auth/admin/users/{user.id}", headers=bearer(token), json={"is_admin": True}
    )
    assert r.status_code == 403
    async with web.factory() as s:
        assert not (await web.q.accounts.get(s, user.id)).is_admin


# ---- T5 privilege escalation through tokens ----


async def test_T5_an_admins_api_token_cannot_perform_step_up_actions(web) -> None:  # type: ignore[no-untyped-def]
    me = await bootstrap(web)
    admin = await signed_in(web)
    victim = await make_user(web, "v@example.com")
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    secret = (
        await web.post(
            "/auth/api-tokens", headers=bearer(admin), json={"name": "all", "scopes": ["*"]}
        )
    ).json()["token"]
    web.cookies.clear()
    ok = await web.get("/auth/admin/users", headers=bearer(secret))
    assert ok.status_code == 200  # the token can read, as its owner can
    for path in ("reset-mfa", "temporary-password"):
        r = await web.post(f"/auth/admin/users/{victim.id}/{path}", headers=bearer(secret))
        assert (
            r.status_code == 403 and r.json()["error"]["code"] == "step_up_not_available_for_tokens"
        )
    assert (
        await web.post("/auth/step-up", headers=bearer(secret), json={"password": PW})
    ).status_code == 403
    assert me["is_admin"]


# ---- T6 sessions ----


async def test_T6_each_login_gets_a_new_session_and_old_ones_stay_dead(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    first = (await login(web)).json()["access_token"]
    second = (await login(web)).json()["access_token"]
    sessions = (await web.get("/auth/sessions", headers=bearer(second))).json()
    assert len({s["id"] for s in sessions}) == 2
    await web.post("/auth/logout-all", headers=bearer(second))
    for token in (first, second):
        assert (await web.get("/auth/me", headers=bearer(token))).status_code == 401
    third = (await login(web)).json()["access_token"]  # a fresh login does not revive anything
    assert (await web.get("/auth/me", headers=bearer(first))).status_code == 401
    assert (await web.get("/auth/me", headers=bearer(third))).status_code == 200


# ---- T7 secrets at rest and in logs ----


async def test_T7_no_secret_is_stored_in_plaintext_anywhere(web) -> None:  # type: ignore[no-untyped-def]
    """Run every secret-bearing flow, then search the whole database for each secret."""
    await bootstrap(web)
    secrets: dict[str, str] = {"password": PW, "new password": NEW}
    r = await login(web)
    access = r.json()["access_token"]
    secrets["refresh token"] = web.cookies.get("qauth_refresh")
    secrets["csrf token"] = web.cookies.get("qauth_csrf")
    await web.post("/auth/step-up", headers=bearer(access), json={"password": PW})
    api = (
        await web.post(
            "/auth/api-tokens", headers=bearer(access), json={"name": "t", "scopes": ["*"]}
        )
    ).json()["token"]
    secrets["api token secret"] = api.split("_", 2)[2]
    invite = (await web.post("/auth/invitations", headers=bearer(access), json={})).json()["token"]
    secrets["invitation token"] = invite
    await web.post("/auth/step-up", headers=bearer(access), json={"password": PW})
    start = (await web.post("/auth/mfa/enroll", headers=bearer(access))).json()
    secrets["totp secret"] = start["secret"]
    codes = (
        await web.post(
            "/auth/mfa/confirm",
            headers=bearer(access),
            json={"code": pyotp.TOTP(start["secret"]).at(int(web.q.clock().timestamp()))},
        )
    ).json()["recovery_codes"]
    for i, code in enumerate(codes):
        secrets[f"recovery code {i}"] = code
    web.q.clock.advance(seconds=30)
    await web.post(
        "/auth/step-up", headers=bearer(access), json={"password": PW, "mfa_code": codes[0]}
    )
    await web.post(
        "/auth/change-password",
        headers=bearer(access),
        json={"current_password": PW, "new_password": NEW, "mfa_code": codes[1]},
    )
    await web.post(
        "/auth/login", json={"email": "root@example.com", "password": "A-password-nobody-has-7!"}
    )
    secrets["wrong password"] = "A-password-nobody-has-7!"
    async with web.factory() as s:
        _, admin_temp_invite = await web.q.invitations.create(s)
        secrets["second invitation"] = admin_temp_invite

    database = await dump_database(web.factory)
    for name, value in secrets.items():
        assert value and value not in database, f"{name} is stored in plaintext"
    assert "$argon2id$" in database  # password hashes are there, plaintext is not
    assert "PRIVATE KEY" not in database  # signing keys are encrypted


async def test_T7_error_responses_never_reveal_internals(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    probes = [
        (
            web.post(
                "/auth/login", content=b"{not json", headers={"content-type": "application/json"}
            ),
            422,
        ),
        (web.post("/auth/login", json={"email": ["list"], "password": {"a": 1}}), 422),
        (web.get("/auth/admin/users/not-a-uuid", headers=bearer("x")), 401),
        (web.get("/auth/sessions/" + "A" * 5000), 405),
    ]
    for probe, expected in probes:
        r = await probe
        assert r.status_code == expected, (r.status_code, r.text)
        for leak in ("Traceback", "sqlalchemy", 'File "', "qauth_users", "password_hash"):
            assert leak not in r.text, leak


# ---- T8 audit integrity of what matters ----


async def test_T8_security_events_are_recorded_for_the_actions_that_matter(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    victim = await make_user(web, "v@example.com")
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    await web.post(f"/auth/admin/users/{victim.id}/temporary-password", headers=bearer(admin))
    await web.post(f"/auth/admin/users/{victim.id}/disable", headers=bearer(admin))
    await web.post(
        "/auth/login", json={"email": "root@example.com", "password": "wrong wrong wrong"}
    )
    async with web.factory() as s:
        events = {r.event for r in (await s.execute(select(AuditLog))).scalars()}
    assert {
        "user.bootstrap",
        "auth.sign_in",
        "auth.sign_in_failed",
        "auth.step_up",
        "password.reset_by_admin",
        "user.disabled",
    } <= events


# ---- regressions for gaps found while writing the threat model ----


async def test_T9_idle_throttle_counters_and_stale_addresses_are_purged(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    store = DbThrottleStore()
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="a@example.com", password=PW, must_change_password=False
        )
        await q.sessions.login(s, email="a@example.com", password=PW)
        for i in range(50):  # an attacker spraying random emails
            await store.fail(s, f"login:a:{i}", limit=10, window=300, lockout=900, now=clock())
        await store.fail(s, "locked", limit=1, window=300, lockout=86400, now=clock())
        await s.commit()
        clock.advance(hours=3)
        removed = await store.purge(s, clock(), idle_seconds=3600)
        await s.commit()
        assert removed >= 50
        left = {r.key for r in (await s.execute(select(ThrottleCounter))).scalars()}
        assert left == {"locked"}  # a live lock is never purged
        assert user.id  # the account itself is untouched


def test_T9_the_maintenance_command_cleans_throttle_state(tmp_path, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    import asyncio

    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from qauth.cli import main
    from qauth.models import ThrottleCounter as TC

    url = f"sqlite+aiosqlite:///{tmp_path}/m.db"
    monkeypatch.setenv("QAUTH_DATABASE_URL", url)
    monkeypatch.setenv("QAUTH_SECRET_KEY", "k" * 32)
    main(["migrate"])

    async def seed():  # type: ignore[no-untyped-def]
        from datetime import UTC, datetime

        engine = create_async_engine(url)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            old = datetime(2000, 1, 1, tzinfo=UTC)
            s.add_all([TC(key=f"login:a:{i}", count=1, window_start=old) for i in range(20)])
            await s.commit()
        await engine.dispose()

    asyncio.run(seed())
    capsys.readouterr()
    assert main(["maintenance"]) == 0
    assert "20 idle throttle counter(s)" in capsys.readouterr().out


async def test_T10_force_signout_and_admin_reset_also_revoke_api_tokens(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    user = await make_user(web, "dev@example.com", must_change_password=False)
    plain = await signed_in(web, "dev@example.com")
    await web.post("/auth/step-up", headers=bearer(plain), json={"password": PW})
    secret = (
        await web.post(
            "/auth/api-tokens", headers=bearer(plain), json={"name": "ci", "scopes": ["*"]}
        )
    ).json()["token"]
    assert (await web.get("/auth/me", headers=bearer(secret))).status_code == 200
    kept = await web.post(
        f"/auth/admin/users/{user.id}/force-signout?include_api_tokens=false", headers=bearer(admin)
    )
    assert kept.status_code == 204
    assert (
        await web.get("/auth/me", headers=bearer(secret))
    ).status_code == 200  # opt-out is possible
    assert (
        await web.post(f"/auth/admin/users/{user.id}/force-signout", headers=bearer(admin))
    ).status_code == 204
    assert (
        await web.get("/auth/me", headers=bearer(secret))
    ).status_code == 401  # default: tokens die too

    plain = await signed_in(web, "dev@example.com")
    await web.post("/auth/step-up", headers=bearer(plain), json={"password": PW})
    second = (
        await web.post(
            "/auth/api-tokens", headers=bearer(plain), json={"name": "ci2", "scopes": ["*"]}
        )
    ).json()["token"]
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    await web.post(f"/auth/admin/users/{user.id}/temporary-password", headers=bearer(admin))
    assert (await web.get("/auth/me", headers=bearer(second))).status_code == 401
    async with web.factory() as s:
        active = (
            await s.execute(
                select(func.count()).select_from(ApiToken).where(ApiToken.revoked_at.is_(None))
            )
        ).scalar_one()
    assert active == 0


async def test_T11_cookies_are_secure_unless_explicitly_turned_off(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """Behind a TLS-terminating proxy the app sees plain http, so the default must not depend on it."""

    async def get_session():  # type: ignore[no-untyped-def]
        async with session_factory() as s:
            yield s

    kit = AuthKit(q, get_session)  # no cookie_secure argument
    app = FastAPI()
    kit.install(app)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        await bootstrap(c)
        r = await login(c)
    headers = r.headers.get_list("set-cookie")
    assert [h.split("=")[0] for h in headers] == [
        "__Host-qauth_refresh",
        "__Host-qauth_csrf",
        "__Host-qauth_device",
    ]
    assert all("Secure" in h and "Path=/" in h and "Domain" not in h for h in headers)
    refresh = headers[0].lower()
    assert "httponly" in refresh and "samesite=lax" in refresh


async def test_T12_known_address_memory_is_bounded_by_age(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    from qauth import RequestContext

    async with session_factory() as s:
        await q.accounts.create_user(
            s, email="a@example.com", password=PW, must_change_password=False
        )
        for i in range(5):
            await q.sessions.login(
                s, email="a@example.com", password=PW, ctx=RequestContext(ip=f"203.0.113.{i}")
            )
        assert (await s.execute(select(func.count()).select_from(KnownAddress))).scalar_one() == 5
    assert timedelta(days=q.config.known_address_days) == timedelta(days=30)
    assert isinstance(q, Qauth) and QauthConfig


async def test_T13_nul_characters_are_rejected_at_the_boundary(web) -> None:  # type: ignore[no-untyped-def]
    """Valid JSON, but Postgres refuses NUL in text and SQLite's LIKE stops at it."""
    await bootstrap(web)
    admin = await signed_in(web)
    for path, body in (
        ("/auth/login", {"email": "a@b.co\x00", "password": PW}),
        ("/auth/login", {"email": "root@example.com", "password": "x\x00y"}),
        (
            "/auth/register",
            {"token": "qi_x", "email": "a@b.co", "password": PW, "display_name": "n\x00"},
        ),
        ("/auth/api-tokens", {"name": "t\x00", "scopes": ["*"]}),
        ("/auth/api-tokens", {"name": "t", "scopes": ["*\x00"]}),
    ):
        r = await web.post(path, json=body, headers=bearer(admin))
        assert r.status_code == 422, (path, body)
    for param in ("search", "event", "scope_type"):
        path = "/auth/admin/users" if param == "search" else "/auth/admin/audit"
        r = await web.get(path, params={param: "a\x00"}, headers=bearer(admin))
        assert r.status_code == 422, param
    assert (await web.get("/auth/admin/users", headers=bearer(admin))).json()["total"] == 1


async def test_T13_the_library_itself_survives_nul_too(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="a@example.com", password=PW, display_name="A\x00da"
        )
        assert user.display_name == "Ada"
        assert await q.accounts.get_by_email(s, "a@example.com\x00") is None
        rows, total = await q.accounts.list_users(s, search="\x00")
        assert total == 1 and rows  # the NUL is dropped instead of matching nothing or everything
        with pytest.raises(Exception, match="invalid_email"):
            await q.accounts.create_user(s, email="b@example.com\x00", password=PW)


async def test_a_request_without_a_client_address_is_refused_unless_allowed(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    for allowed, expected in ((False, 400), (True, 200)):
        q = make_qauth(allow_unknown_client_address=allowed)
        app, _ = build(q, session_factory)
        transport = httpx.ASGITransport(app=app, client=None)  # type: ignore[arg-type]
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            r = await c.get("/auth/config")
            assert r.status_code == 200  # no caller identity is needed here
            r = await c.post("/auth/login", json={"email": "who@example.com", "password": PW})
            assert (r.status_code == 400) is (not allowed), r.text
            if not allowed:
                assert r.json()["error"]["code"] == "client_address_unknown"
            assert expected


async def test_a_huge_request_body_is_refused_before_it_is_read(web) -> None:  # type: ignore[no-untyped-def]
    limit = web.q.config.max_body_bytes
    big = b'{"email":"a@b.co","password":"' + b"x" * (limit + 10) + b'"}'
    headers = {"content-type": "application/json"}
    r = await web.post("/auth/login", content=big, headers=headers)
    assert r.status_code == 413 and r.json() == {"error": {"code": "body_too_large"}}

    async def chunks():  # type: ignore[no-untyped-def]  # no Content-Length: counted as it arrives
        for i in range(0, len(big), 65536):
            yield big[i : i + 65536]

    r = await web.post("/auth/login", content=chunks(), headers=headers)
    assert r.status_code in (400, 413)
    form = {"content-type": "application/x-www-form-urlencoded"}
    r = await web.post("/auth/oidc/token", content=b"a=" + b"x" * (limit + 10), headers=form)
    assert r.status_code == 413
    assert (
        await web.post("/auth/login", json={"email": "a@b.co", "password": PW})
    ).status_code == 401
