# SPDX-License-Identifier: Apache-2.0
"""Low audit findings: cross-site cookie requests (SEC-254), what a narrow API token learns (SEC-335)."""

import httpx
import pytest

from http_helpers import PW, Factory, bearer, bootstrap, build, login, make_user, signed_in


@pytest.fixture
async def web(q, session_factory: Factory):  # type: ignore[no-untyped-def]
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


async def test_a_browser_marked_cross_site_cannot_use_the_cookie_routes(web) -> None:  # type: ignore[no-untyped-def]
    """SEC-254."""
    await bootstrap(web)
    assert (await login(web)).status_code == 200
    csrf = web.cookies.get("qauth_csrf")
    assert csrf
    for site in ("cross-site", "same-site"):
        r = await web.post("/auth/refresh", headers={"X-CSRF-Token": csrf, "Sec-Fetch-Site": site})
        assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed", site
        r = await web.post("/auth/logout", headers={"X-CSRF-Token": csrf, "Sec-Fetch-Site": site})
        assert r.status_code == 403, site
    ok = await web.post(
        "/auth/refresh", headers={"X-CSRF-Token": csrf, "Sec-Fetch-Site": "same-origin"}
    )
    assert ok.status_code == 200
    csrf = web.cookies.get("qauth_csrf")
    assert (
        await web.post("/auth/refresh", headers={"X-CSRF-Token": csrf})
    ).status_code == 200  # no header: as before


async def test_a_narrow_api_token_learns_only_its_owners_id(web) -> None:  # type: ignore[no-untyped-def]
    """SEC-335."""
    await bootstrap(web)
    await make_user(web, "dev@example.com", must_change_password=False)
    plain = await signed_in(web, "dev@example.com")
    await web.post("/auth/step-up", headers=bearer(plain), json={"password": PW})
    narrow = (
        await web.post(
            "/auth/api-tokens",
            headers=bearer(plain),
            json={"name": "n", "scopes": ["qplan.issue.create"]},
        )
    ).json()["token"]
    wide = (
        await web.post(
            "/auth/api-tokens", headers=bearer(plain), json={"name": "w", "scopes": ["*"]}
        )
    ).json()["token"]
    seen = (await web.get("/auth/me", headers=bearer(narrow))).json()
    assert seen["kind"] == "token" and seen["user"]["email"] == "" and seen["roles"] == []
    assert seen["user"]["id"]
    assert (await web.get("/auth/me", headers=bearer(wide))).json()["user"][
        "email"
    ] == "dev@example.com"
    assert (await web.get("/auth/me", headers=bearer(plain))).json()["user"][
        "email"
    ] == "dev@example.com"
