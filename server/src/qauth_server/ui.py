# SPDX-License-Identifier: Apache-2.0
"""The web UI: a small single-page app (plain JavaScript modules, no build step) served from here.

Every page is the same HTML shell; the script draws the right screen for the address. The shell has
no inline script or style, so the strict content security policy holds. The UI only ever talks to the
JSON API on the same origin.
"""

import asyncio
import hashlib
import html
import posixpath
import re
from importlib import resources
from pathlib import Path
from typing import Any

from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from fastapi import FastAPI, Response

from .qrstyle import soft_qr_svg

# screens the script can draw; email links and SSO errors land on these paths
PAGES = {
    "/",
    "/login",
    "/register",
    "/forgot-password",
    "/reset-password",
    "/verify-email",
    "/confirm-email-change",
}
ASSETS = Path(str(resources.files("qauth_server") / "ui_assets"))
NO_STORE = {"Cache-Control": "no-store"}
MAX_URI_BYTES = 1000  # UTF-8 bytes; a level H code holds about 1270
QR_WINDOW, QR_PER_WINDOW = 60, 20  # QR codes drawn per person per minute
TYPES = {
    ".js": "text/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml",
}


IMMUTABLE = {"Cache-Control": "public, max-age=31536000, immutable"}
_VERSION = re.compile(r"^v-([0-9a-f]{12})/(.+)$")


def _build_id() -> str:
    """CLI-098: a hash of every asset file. The page names its files under /_ui/v-<hash>/, and the
    modules' relative imports stay under that prefix, so each version is cached for a year and a new
    build is a new set of URLs."""
    digest = hashlib.sha256()
    for file in sorted(p for p in ASSETS.rglob("*") if p.is_file()):
        digest.update(
            file.relative_to(ASSETS).as_posix().encode() + b"\0" + file.read_bytes() + b"\0"
        )
    return digest.hexdigest()[:12]


BUILD = _build_id()


_STATIC_IMPORT = re.compile(r'^import\s[^;]*?from\s+"(\./[^"]+|\.\./[^"]+)"', re.MULTILINE)


def _preload(entry: str = "js/main.js") -> list[str]:
    """Every module the entry point imports statically, found by reading the files, so the browser
    fetches them in parallel instead of one import level at a time. Lazy `import()` is left out."""
    found: list[str] = []
    todo = [entry]
    while todo:
        name = todo.pop()
        if name in found:
            continue
        found.append(name)
        try:
            source = (ASSETS / name).read_text(encoding="utf-8")
        except OSError:
            continue
        for ref in _STATIC_IMPORT.findall(source):
            todo.append(posixpath.normpath(posixpath.join(posixpath.dirname(name), ref)))
    return [n for n in found if n != entry]


class QrIn(BaseModel):
    uri: str = Field(max_length=1000)


def _shell(settings: Any, custom_css: bool) -> str:
    name = html.escape(settings.ui_name)
    prefix = html.escape(settings.prefix, quote=True)
    css = '<link rel="stylesheet" href="/_ui/custom.css">' if custom_css else ""
    v = f"/_ui/v-{BUILD}"
    preload = "".join(f'<link rel="modulepreload" href="{v}/{n}">\n' for n in _preload())
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="text-scale" content="scale">
<meta name="qauth-prefix" content="{prefix}">
<meta name="qauth-name" content="{name}">
<title>{name}</title>
<link rel="icon" type="image/svg+xml" href="/_ui/logo.svg">
<link rel="stylesheet" href="{v}/app.css">
{css}
{preload}<script type="module" src="{v}/js/main.js"></script>
</head>
<body>
<noscript><p class="noscript">This page needs JavaScript to sign you in.</p></noscript>
<div id="app"></div>
</body>
</html>
"""


def install_ui(app: FastAPI, kit: Any | None, settings: Any) -> None:
    """The pages and assets; with a `kit` (this process also runs the API) the QR route too."""
    custom = Path(settings.ui_theme) if settings.ui_theme else None
    page = _shell(settings, custom is not None)

    def shell_response() -> HTMLResponse:
        return HTMLResponse(page, headers=NO_STORE)

    for path in sorted(PAGES):
        app.add_api_route(path, shell_response, methods=["GET"], include_in_schema=False)

    @app.get("/account/{rest:path}", include_in_schema=False)
    async def account_pages(rest: str) -> HTMLResponse:
        return shell_response()

    @app.get("/account", include_in_schema=False)
    async def account_root() -> HTMLResponse:
        return shell_response()

    @app.get("/admin/{rest:path}", include_in_schema=False)
    async def admin_pages(rest: str) -> HTMLResponse:
        return shell_response()

    @app.get("/admin", include_in_schema=False)
    async def admin_root() -> HTMLResponse:
        return shell_response()

    @app.get("/p/{rest:path}", include_in_schema=False)
    async def project_pages(rest: str) -> HTMLResponse:
        return shell_response()  # inside one project (its own people, settings, authenticator)

    @app.get("/_ui/custom.css", include_in_schema=False)
    async def custom_css() -> Response:
        if custom is None or not custom.is_file():
            return Response(status_code=404)
        return FileResponse(custom, media_type="text/css", headers=NO_STORE)

    @app.get("/_ui/{path:path}", include_in_schema=False)
    async def asset(path: str) -> Response:
        cache = {"Cache-Control": "no-cache"}
        versioned = _VERSION.match(path)
        if versioned is not None:
            if versioned.group(1) != BUILD:
                return Response(status_code=404)  # a page from an older build: it reloads
            path, cache = versioned.group(2), IMMUTABLE
        if "\x00" in path:
            return Response(status_code=404)  # resolve() would raise on it
        try:
            target = (ASSETS / path).resolve()
        except (OSError, ValueError):
            return Response(status_code=404)
        if not target.is_file() or ASSETS.resolve() not in target.parents:
            return Response(status_code=404)  # no path tricks out of the asset folder
        media = TYPES.get(target.suffix)
        if media is None:
            return Response(status_code=404)
        return FileResponse(target, media_type=media, headers=cache)

    if kit is not None:
        install_qr(app, kit)


def install_qr(app: FastAPI, kit: Any) -> None:
    """The one UI route that needs the database (a signed-in person): the API service keeps it when the pages are served elsewhere."""

    @app.post("/_ui/qr", include_in_schema=False)
    async def qr_code(body: QrIn, principal: kit.UserSession, session: kit.SessionDep) -> Response:
        """A QR code for an authenticator-app link, drawn here so no third party sees the secret."""
        tries = await kit.q.stores.throttle.hit(
            session, f"qr:{principal.user_id.hex}", window=QR_WINDOW, now=kit.q.clock()
        )
        await session.commit()
        if tries > QR_PER_WINDOW:  # drawing costs CPU, and setting up an app needs one or two
            return JSONResponse(
                {"error": {"code": "rate_limited"}},
                status_code=429,
                headers={**NO_STORE, "Retry-After": str(QR_WINDOW)},
            )
        if not body.uri.startswith("otpauth://totp/") or len(body.uri.encode()) > MAX_URI_BYTES:
            return JSONResponse({"error": {"code": "invalid_request"}}, status_code=422)
        try:
            svg = await asyncio.to_thread(soft_qr_svg, body.uri)  # drawing is CPU work
        except ValueError:  # does not fit in a QR code (segno's DataOverflowError)
            return JSONResponse({"error": {"code": "invalid_request"}}, status_code=422)
        return Response(svg, media_type="image/svg+xml", headers=NO_STORE)
