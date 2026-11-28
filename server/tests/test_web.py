# SPDX-License-Identifier: Apache-2.0
"""One image, two services: `QAUTH_ROLE=api` serves the API, `QAUTH_ROLE=web` the pages and forwards the rest."""

import httpx
import pytest
from qauth_server.app import create_app
from qauth_server.settings import Settings, SettingsError
from qauth_server.ui import BUILD
from qauth_server.web import create_web_app

PW = "Correct-horse-battery-9"


def env(tmp_path, **extra: str) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {
        "QAUTH_SECRET_KEY": "k" * 40,
        "QAUTH_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/web.db",
        "QAUTH_COOKIE_SECURE": "false",
        "QAUTH_BACKGROUND": "false",
        "QAUTH_AUTO_MIGRATE": "true",
        "QAUTH_ALLOW_OPEN_BOOTSTRAP": "true",
        **extra,
    }


@pytest.fixture
async def pair(tmp_path):  # type: ignore[no-untyped-def]
    """A browser's view: the web app, whose forwarding client is wired straight to the api app."""
    api = create_app(Settings.from_env(env(tmp_path, QAUTH_ROLE="api")))
    web = create_web_app(
        Settings.from_env(
            {"QAUTH_ROLE": "web", "QAUTH_API_URL": "http://api", "QAUTH_COOKIE_SECURE": "false"}
        )
    )
    async with api.router.lifespan_context(api), web.router.lifespan_context(web):
        await web.state.client.aclose()
        web.state.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api), base_url="http://api"
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=web), base_url="http://test"
        ) as c:
            yield api, web, c


def test_the_web_role_needs_an_api_address_and_no_key_or_database() -> None:
    s = Settings.from_env({"QAUTH_ROLE": "web", "QAUTH_API_URL": "http://qauth:8080/"})
    assert s.role == "web" and s.api_url == "http://qauth:8080"
    shared = (
        Settings.from_env(  # the .env the API uses may be passed along: its secrets are ignored
            {
                "QAUTH_ROLE": "web",
                "QAUTH_API_URL": "http://q:8080",
                "QAUTH_SECRET_KEY": "CHANGE_ME_x",
                "QAUTH_SETUP_TOKEN": "CHANGE_ME_y",
            }
        )
    )
    assert "CHANGE_ME" not in shared.config.secret_key
    with pytest.raises(SettingsError, match="QAUTH_API_URL"):
        Settings.from_env({"QAUTH_ROLE": "web"})
    with pytest.raises(SettingsError, match="QAUTH_ROLE"):
        Settings.from_env({"QAUTH_ROLE": "frontend"})
    with pytest.raises(SettingsError, match="only the web role"):
        Settings.from_env(
            {
                "QAUTH_SECRET_KEY": "k" * 40,
                "QAUTH_DATABASE_URL": "sqlite+aiosqlite:///x.db",
                "QAUTH_API_URL": "http://x",
            }
        )


async def test_the_api_role_has_no_pages_but_keeps_the_qr_route(tmp_path) -> None:  # type: ignore[no-untyped-def]
    app = create_app(Settings.from_env(env(tmp_path, QAUTH_ROLE="api")))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        assert (await c.get("/login")).status_code == 404
        assert (await c.get(f"/_ui/v-{BUILD}/js/main.js")).status_code == 404
        assert (await c.get("/auth/live")).status_code == 200
        assert (
            await c.post("/_ui/qr", json={"uri": "otpauth://totp/x?secret=A"})
        ).status_code == 401


async def test_the_web_role_serves_pages_and_files_itself(pair) -> None:  # type: ignore[no-untyped-def]
    _, _, c = pair
    for path in (
        "/",
        "/login",
        "/account/security",
        "/admin/users",
        "/p/c_0123456789abcdef01234567",
    ):
        r = await c.get(path)
        assert r.status_code == 200 and '<div id="app"></div>' in r.text, path
        assert "content-security-policy" in r.headers
    js = await c.get(f"/_ui/v-{BUILD}/js/main.js")
    assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
    assert (await c.get("/_ui/live")).json() == {"status": "ok"}
    assert (await c.get("/_ui/ready")).status_code == 200


async def test_everything_else_is_forwarded_to_the_api(pair) -> None:  # type: ignore[no-untyped-def]
    _, _, c = pair
    assert (await c.get("/auth/live")).json() == {"status": "ok"}
    r = await c.post("/auth/bootstrap", json={"email": "root@example.com", "password": PW})
    assert r.status_code == 201, r.text
    r = await c.post("/auth/login", json={"email": "root@example.com", "password": PW})
    assert r.status_code == 200 and r.json()["access_token"]
    assert r.headers.get_list("set-cookie"), "the API's cookies reach the browser"
    token = r.json()["access_token"]
    me = await c.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200 and "root@example.com" in me.text
    assert (await c.get("/auth/no-such-route")).status_code == 404  # the API's answer, not a page
    qr = await c.post(
        "/_ui/qr",
        json={"uri": "otpauth://totp/x?secret=ABCDEFGH"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert qr.status_code in (200, 401, 403), qr.text  # reaches the API (a session may be needed)


async def test_an_unreachable_api_is_a_502_not_a_hang(tmp_path) -> None:  # type: ignore[no-untyped-def]
    web = create_web_app(
        Settings.from_env(
            {
                "QAUTH_ROLE": "web",
                "QAUTH_API_URL": "http://127.0.0.1:9",
                "QAUTH_COOKIE_SECURE": "false",
            }
        )
    )
    async with (
        web.router.lifespan_context(web),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=web), base_url="http://test") as c,
    ):
        assert (await c.get("/auth/live")).status_code == 502
        assert (await c.get("/_ui/live")).status_code == 200  # the page process itself is fine
        assert (await c.get("/_ui/ready")).status_code == 503


async def test_the_caller_address_is_one_value_and_a_forged_header_is_dropped() -> None:
    seen: list[str | None] = []

    from fastapi import FastAPI, Request

    upstream = FastAPI()

    @upstream.get("/auth/x")
    async def echo(request: Request) -> dict[str, str]:
        seen.append(request.headers.get("x-forwarded-for"))
        return {}

    async def call(trusted: str | None, header: str | None) -> str | None:
        extra = {"QAUTH_TRUSTED_PROXIES": trusted} if trusted else {}
        web = create_web_app(
            Settings.from_env(
                {
                    "QAUTH_ROLE": "web",
                    "QAUTH_API_URL": "http://api",
                    "QAUTH_COOKIE_SECURE": "false",
                    **extra,
                }
            )
        )
        async with web.router.lifespan_context(web):
            await web.state.client.aclose()
            web.state.client = httpx.AsyncClient(
                transport=httpx.ASGITransport(app=upstream), base_url="http://api"
            )
            transport = httpx.ASGITransport(app=web, client=("203.0.113.9", 5000))
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
                await c.get("/auth/x", headers={"X-Forwarded-For": header} if header else {})
        return seen[-1]

    assert (
        await call(None, "9.9.9.9") == "203.0.113.9"
    )  # nobody in front: the forged value is not believed
    assert await call(None, None) == "203.0.113.9"
    assert (
        await call("203.0.113.0/24", "198.51.100.7") == "198.51.100.7"
    )  # a trusted proxy's word is passed on, once
    assert await call("203.0.113.0/24", "9.9.9.9, 198.51.100.7") == "198.51.100.7"
