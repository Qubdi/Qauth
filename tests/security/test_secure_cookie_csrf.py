# SPDX-License-Identifier: Apache-2.0
"""T1/T11: refresh and logout with the secure (__Host-) cookie names still need the CSRF header."""

import httpx
import pytest

from http_helpers import Factory, bootstrap, build, login


@pytest.fixture
async def secure_web(q, session_factory: Factory):  # type: ignore[no-untyped-def]
    app, _kit = build(q, session_factory, cookie_secure=True)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


async def test_secure_cookies_refresh_and_logout_need_the_csrf_header(secure_web) -> None:  # type: ignore[no-untyped-def]
    web = secure_web
    await bootstrap(web)
    assert (await login(web)).status_code == 200
    csrf = web.cookies.get("__Host-qauth_csrf")
    assert csrf and web.cookies.get("__Host-qauth_refresh")

    assert (await web.post("/auth/refresh")).status_code == 403
    assert (await web.post("/auth/refresh", headers={"X-CSRF-Token": "wrong"})).status_code == 403
    assert (await web.post("/auth/logout")).status_code == 403

    refreshed = await web.post("/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert refreshed.status_code == 200 and refreshed.json()["access_token"]
    csrf = web.cookies.get("__Host-qauth_csrf")
    assert (await web.post("/auth/logout", headers={"X-CSRF-Token": csrf})).status_code in (
        200,
        204,
    )
    assert (await web.post("/auth/refresh", headers={"X-CSRF-Token": csrf})).status_code == 401
