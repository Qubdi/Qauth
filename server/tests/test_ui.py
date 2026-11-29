# SPDX-License-Identifier: Apache-2.0
import re
from pathlib import Path

import httpx
import pytest
from qauth_server.app import create_app
from qauth_server.settings import Settings
from qauth_server.ui import BUILD

PW = "Correct-horse-battery-9"
ASSETS = Path(__file__).parent.parent / "src" / "qauth_server" / "ui_assets"


def settings(tmp_path, **extra: str) -> Settings:  # type: ignore[no-untyped-def]
    return Settings.from_env(
        {
            "QAUTH_SECRET_KEY": "k" * 40,
            "QAUTH_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/ui.db",
            "QAUTH_COOKIE_SECURE": "false",
            "QAUTH_BACKGROUND": "false",
            "QAUTH_AUTO_MIGRATE": "true",
            "QAUTH_UI_NAME": "Acme <ID>",
            "QAUTH_ALLOW_OPEN_BOOTSTRAP": "true",
            **extra,
        }
    )


@pytest.fixture
async def client(tmp_path):  # type: ignore[no-untyped-def]
    app = create_app(settings(tmp_path))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        yield c


async def signed_in(c) -> str:  # type: ignore[no-untyped-def]
    await c.post("/auth/bootstrap", json={"email": "root@example.com", "password": PW})
    return (await c.post("/auth/login", json={"email": "root@example.com", "password": PW})).json()[
        "access_token"
    ]


PAGES = [
    "/",
    "/login",
    "/register",
    "/forgot-password",
    "/reset-password",
    "/verify-email",
    "/confirm-email-change",
    "/account",
    "/account/security",
    "/account/two-step",
    "/account/tokens",
    "/admin",
    "/admin/audit",
    "/admin/reports",
    "/p/c_0123456789abcdef01234567",
    "/p/c_0123456789abcdef01234567/two-step",
    "/admin/settings/sign-up",
    "/admin/roles",
    "/admin/settings/email",
    "/admin/settings/shared-login",
    "/admin/users/0194c0de-0000-7000-8000-000000000001",
]


@pytest.mark.parametrize("path", PAGES)
async def test_every_screen_serves_the_same_shell(client, path: str) -> None:
    r = await client.get(path)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert r.headers["cache-control"] == "no-store"
    assert '<div id="app"></div>' in r.text and f'src="/_ui/v-{BUILD}/js/main.js"' in r.text


async def test_the_shell_has_no_inline_script_or_style(client) -> None:
    """The content security policy forbids both, so the page must not need either."""
    html = (await client.get("/login")).text
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)  # every script has a src
    assert not re.search(r"\son[a-z]+\s*=", html) and "style=" not in html and "<style" not in html
    assert "javascript:" not in html
    csp = (await client.get("/login")).headers["content-security-policy"]
    assert (
        "'unsafe-inline'" not in csp
        and "script-src 'self'" in csp
        and "frame-ancestors 'none'" in csp
    )


async def test_the_name_is_escaped_into_the_page(client) -> None:
    html = (await client.get("/login")).text
    assert "<title>Acme &lt;ID&gt;</title>" in html and "<ID>" not in html


async def test_assets_are_served_with_the_right_types(client) -> None:
    css = await client.get("/_ui/app.css")
    js = await client.get("/_ui/js/main.js")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
    assert (await client.get("/_ui/js/views/account.js")).status_code == 200
    assert (await client.get("/_ui/js/does-not-exist.js")).status_code == 404
    assert (await client.get("/_ui/js/")).status_code == 404


async def test_versioned_assets_are_cached_for_a_year_and_old_builds_are_gone(client) -> None:
    """CLI-098: the page names files under /_ui/v-<hash>/; plain paths keep revalidating."""
    new = await client.get(f"/_ui/v-{BUILD}/js/views/account.js")
    assert new.status_code == 200
    assert new.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert (await client.get("/_ui/js/main.js")).headers["cache-control"] == "no-cache"
    assert (await client.get("/_ui/v-000000000000/js/main.js")).status_code == 404
    assert (await client.get(f"/_ui/v-{BUILD}/js/does-not-exist.js")).status_code == 404
    page = (await client.get("/login")).text
    assert f"/_ui/v-{BUILD}/app.css" in page and f'href="/_ui/v-{BUILD}/js/' in page


@pytest.mark.parametrize(
    "path",
    [
        "/_ui/../app.py",
        "/_ui/..%2fapp.py",
        "/_ui/js/..%2f..%2f__init__.py",
        "/_ui/%2e%2e/%2e%2e/settings.py",
        "/_ui//etc/passwd",
    ],
)
async def test_assets_cannot_be_used_to_read_other_files(client, path: str) -> None:
    r = await client.get(path)
    assert (
        r.status_code in (404, 400) and "SettingsError" not in r.text and "create_app" not in r.text
    )


async def test_a_nul_byte_in_an_asset_path_is_a_404_not_a_500(client) -> None:
    assert (await client.get("/_ui/js/%00.js")).status_code == 404


async def test_an_oversize_non_ascii_qr_uri_is_refused_not_a_500(client) -> None:
    headers = {"Authorization": f"Bearer {await signed_in(client)}"}
    uri = "otpauth://totp/" + "\u00e9" * 900  # 900 characters, 1800 bytes
    r = await client.post("/_ui/qr", json={"uri": uri}, headers=headers)
    assert r.status_code == 422


async def test_unknown_api_paths_are_json_not_the_shell(client) -> None:
    r = await client.get("/auth/nope")
    assert r.status_code == 404 and "application/json" in r.headers["content-type"]
    assert (await client.get("/random-page")).status_code == 404


async def test_the_qr_code_is_drawn_locally_and_needs_sign_in(client) -> None:
    uri = "otpauth://totp/Acme:ann@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme"
    assert (await client.post("/_ui/qr", json={"uri": uri})).status_code == 401
    token = await signed_in(client)
    headers = {"Authorization": f"Bearer {token}"}
    r = await client.post("/_ui/qr", json={"uri": uri}, headers=headers)
    assert (
        r.status_code == 200
        and r.headers["content-type"].startswith("image/svg+xml")
        and "<svg" in r.text
    )
    # shown as an <img>, a picture without its namespace is not drawn: the QR code looked broken
    assert 'xmlns="http://www.w3.org/2000/svg"' in r.text
    assert r.headers["cache-control"] == "no-store"
    for bad in ("https://evil.example.com/x", "otpauth://hotp/x", "javascript:alert(1)", ""):
        assert (await client.post("/_ui/qr", json={"uri": bad}, headers=headers)).status_code == 422
    assert (
        await client.post("/_ui/qr", json={"uri": "otpauth://totp/" + "a" * 1100}, headers=headers)
    ).status_code == 422


async def test_the_qr_route_is_rate_limited_per_person(client) -> None:
    uri = "otpauth://totp/Acme:ann@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme"
    headers = {"Authorization": f"Bearer {await signed_in(client)}"}
    codes = [
        (await client.post("/_ui/qr", json={"uri": uri}, headers=headers)).status_code
        for _ in range(25)
    ]
    assert codes[:20] == [200] * 20 and codes[20:] == [429] * 5


async def test_a_custom_stylesheet_can_theme_the_ui(tmp_path) -> None:  # type: ignore[no-untyped-def]
    css = tmp_path / "theme.css"
    css.write_text(":root { --accent: #c2410c; }\n")
    app = create_app(settings(tmp_path, QAUTH_UI_THEME=str(css)))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        assert 'href="/_ui/custom.css"' in (await c.get("/login")).text
        r = await c.get("/_ui/custom.css")
        assert (
            r.status_code == 200
            and "--accent: #c2410c" in r.text
            and r.headers["content-type"].startswith("text/css")
        )


async def test_no_custom_stylesheet_means_no_link_and_no_file(client) -> None:
    assert "custom.css" not in (await client.get("/login")).text
    assert (await client.get("/_ui/custom.css")).status_code == 404


async def test_the_ui_can_be_switched_off(tmp_path) -> None:  # type: ignore[no-untyped-def]
    app = create_app(settings(tmp_path, QAUTH_UI="false"))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        assert (await c.get("/login")).status_code == 404 and (
            await c.get("/auth/health")
        ).status_code == 200


def test_the_scripts_never_write_markup() -> None:
    """The UI builds DOM with textContent only, so nothing from the server can become HTML."""
    forbidden = re.compile(
        r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|setAttribute\(\s*['\"](?:on|srcdoc)|createContextualFragment|DOMParser|\.srcdoc\b"
    )
    for path in ASSETS.rglob("*.js"):
        assert not forbidden.search(path.read_text()), path.name


def test_every_script_has_a_licence_header_and_nothing_loads_from_elsewhere() -> None:
    sinks = re.compile(
        r"(fetch|import|XMLHttpRequest|WebSocket|EventSource|sendBeacon|Worker)\s*\(\s*[\"'`]https?://"
        r"|\b(src|href|action)\s*[:=]\s*[\"'`]https?://"
    )
    for path in ASSETS.rglob("*.js"):
        text = path.read_text()
        assert "SPDX-License-Identifier: Apache-2.0" in text.splitlines()[0], path.name
        assert not sinks.search(text), (
            path.name
        )  # example addresses in placeholders are fine; loading is not
    for path in ASSETS.glob("*.css"):
        assert "url(http" not in path.read_text() and "@import" not in path.read_text(), path.name


def test_the_scripts_follow_the_configured_prefix_and_use_no_half_made_menu() -> None:
    """The API prefix comes from the page (CLI-025), and `role=menu` needs arrow-key handling the UI lacks (CLI-013)."""
    for path in ASSETS.rglob("*.js"):
        text = path.read_text()
        if path.name != "api.js":
            assert not re.search(r"[`\"']/auth/", text), path.name
        # a listbox popup (the custom select) handles arrows itself; a bare menu does not
        assert 'role: "menu' not in text and not re.search(r'haspopup"?:\s*"(?!listbox)', text), (
            path.name
        )


async def test_the_shell_preloads_the_sign_in_modules_but_not_the_admin_screens(client) -> None:
    html = (await client.get("/login")).text
    links = re.findall(r'<link rel="modulepreload" href="([^"]+)"', html)
    v = f"/_ui/v-{BUILD}"
    assert f"{v}/js/shell.js" in links and f"{v}/js/views/public.js" in links
    assert f"{v}/js/views/admin.js" not in links and f"{v}/js/views/account.js" not in links
    for href in links:  # every hint points at a real asset
        assert (await client.get(href)).status_code == 200, href
    main = (ASSETS / "js" / "main.js").read_text()
    assert "import(" in main and 'from "./views/admin.js"' not in main
