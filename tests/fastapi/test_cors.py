# SPDX-License-Identifier: Apache-2.0
"""Which websites may call the API from a browser: the ones an app lists, and nobody else."""

import httpx
import pytest

from flows import ISSUER_HOST, app_in, group, pool_boss
from http_helpers import PW, Factory, bearer, bootstrap, build
from qauth.fastapi.cors import OriginsMiddleware

APP = "https://app.example.com"


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)
    app.add_middleware(OriginsMiddleware, q=q, factory=session_factory, prefix="/auth")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def with_app(idp):  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    realm = await group(idp)
    one = await app_in(idp, "QBase", realm)
    _, boss = await pool_boss(idp, one)
    return one, boss


async def set_origins(idp, one, boss, *origins):  # type: ignore[no-untyped-def]
    await idp.post("/auth/step-up", headers=bearer(boss), json={"password": PW})
    return await idp.put(
        f"/auth/admin/projects/{one.client_id}/origins",
        headers=bearer(boss),
        json={"origins": list(origins)},
    )


async def test_nobody_is_allowed_until_an_app_lists_an_origin(idp) -> None:  # type: ignore[no-untyped-def]
    one, _boss = await with_app(idp)
    r = await idp.get("/auth/config", headers={"origin": APP})
    assert (
        r.status_code == 200 and "access-control-allow-origin" not in r.headers
    )  # the browser keeps it
    assert r.headers["vary"] == "Origin"
    pre = await idp.options(
        "/auth/login", headers={"origin": APP, "access-control-request-method": "POST"}
    )
    assert pre.status_code == 403 and "access-control-allow-origin" not in pre.headers
    # no origin at all (a script, curl): nothing changes
    plain = await idp.get("/auth/config")
    assert plain.status_code == 200 and "access-control-allow-origin" not in plain.headers
    assert one  # an app exists, but lists no origin


async def test_an_origin_an_app_lists_may_call_the_api(idp) -> None:  # type: ignore[no-untyped-def]
    one, boss = await with_app(idp)
    r = await set_origins(idp, one, boss, "https://App.Example.com/", "http://localhost:3000")
    assert r.status_code == 200 and r.json()["origins"] == ["http://localhost:3000", APP]
    idp.q.projects._origins_cache = None  # (a change shows within seconds; the test need not wait)
    # the preflight: the method and headers a sign-in page sends
    pre = await idp.options(
        "/auth/login",
        headers={
            "origin": APP,
            "access-control-request-method": "POST",
            "access-control-request-headers": "content-type",
        },
    )
    assert pre.status_code == 204
    assert pre.headers["access-control-allow-origin"] == APP
    assert "POST" in pre.headers["access-control-allow-methods"]
    assert "authorization" in pre.headers["access-control-allow-headers"]
    assert "access-control-allow-credentials" not in pre.headers  # cookies never cross origins
    assert pre.headers["access-control-allow-origin"] != "*"
    # the call itself
    r = await idp.get("/auth/config", headers={"origin": APP})
    assert r.headers["access-control-allow-origin"] == APP and r.headers["vary"] == "Origin"
    assert "retry-after" in r.headers.get("access-control-expose-headers", "")
    assert "x-qauth-api" in r.headers.get("access-control-expose-headers", "")  # API-329
    # another site is still refused, and so is a look-alike
    for other in (
        "https://evil.example.com",
        "https://app.example.com.evil.io",
        "http://app.example.com",
    ):
        r = await idp.get("/auth/config", headers={"origin": other})
        assert "access-control-allow-origin" not in r.headers, other
    # QAuth's own pages are the same origin: no CORS headers are needed
    own = await idp.get("/auth/config", headers={"origin": ISSUER_HOST})
    assert "access-control-allow-origin" not in own.headers and own.status_code == 200


async def test_only_the_api_prefix_and_only_enabled_apps_count(idp) -> None:  # type: ignore[no-untyped-def]
    one, boss = await with_app(idp)
    await set_origins(idp, one, boss, APP)
    idp.q.projects._origins_cache = None
    other = await idp.get("/open", headers={"origin": APP})  # not under /auth
    assert "access-control-allow-origin" not in other.headers
    async with idp.factory() as s:
        await idp.q.oidc.update_client(s, one.client_id, enabled=False)
    idp.q.projects._origins_cache = None
    r = await idp.get("/auth/config", headers={"origin": APP})
    assert "access-control-allow-origin" not in r.headers  # a turned-off app lets nobody in


async def test_the_list_is_checked(idp) -> None:  # type: ignore[no-untyped-def]
    one, boss = await with_app(idp)
    for bad in (
        "*",
        "https://*.example.com",
        "https://app.example.com/path",
        "http://app.example.com",  # not https
        "ftp://app.example.com",
        "https://user@app.example.com",
        "app.example.com",
    ):
        r = await set_origins(idp, one, boss, bad)
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_origin", bad
    too_many = [f"https://a{i}.example.com" for i in range(21)]
    assert (await set_origins(idp, one, boss, *too_many)).status_code == 422
    assert (await set_origins(idp, one, boss)).json() == {"origins": []}  # empty clears
    view = (await idp.get(f"/auth/admin/projects/{one.client_id}", headers=bearer(boss))).json()
    assert view["allowed_origins"] == []


async def test_an_origin_is_judged_by_the_app_it_names(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-155: app A's origin does not unlock app B's sign-in or config."""
    one, boss = await with_app(idp)
    realm = await group(idp, "Other")
    two = await app_in(idp, "Shop", realm)
    await set_origins(idp, one, boss, APP)
    idp.q.projects._origins_cache = None
    mine = await idp.get(
        "/auth/config", params={"client_id": one.client_id}, headers={"origin": APP}
    )
    assert mine.headers["access-control-allow-origin"] == APP
    theirs = await idp.get(
        "/auth/config", params={"client_id": two.client_id}, headers={"origin": APP}
    )
    assert "access-control-allow-origin" not in theirs.headers  # the browser keeps it from the page
    r = await idp.post(
        "/auth/login",
        json={"email": "x@example.com", "password": PW, "client_id": two.client_id},
        headers={"origin": APP},
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "origin_not_allowed"
