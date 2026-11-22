# SPDX-License-Identifier: Apache-2.0
"""The web UI: a small single-page app (plain JavaScript modules, no build step) served from here.

Every page is the same HTML shell; the script draws the right screen for the address. The shell has
no inline script or style, so the strict content security policy holds. The UI only ever talks to the
JSON API on the same origin.
"""

import html
import io
from importlib import resources
from pathlib import Path
from typing import Any

import segno
from fastapi import FastAPI, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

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
PAGE_PREFIXES = ("/account", "/admin")
ASSETS = Path(str(resources.files("qauth_server") / "ui_assets"))
NO_STORE = {"Cache-Control": "no-store"}
TYPES = {
    ".js": "text/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}


class QrIn(BaseModel):
    uri: str = Field(max_length=1000)


def _shell(settings: Any, custom_css: bool) -> str:
    name = html.escape(settings.ui_name)
    prefix = html.escape(settings.prefix, quote=True)
    css = '<link rel="stylesheet" href="/_ui/custom.css">' if custom_css else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="qauth-prefix" content="{prefix}">
<meta name="qauth-name" content="{name}">
<title>{name}</title>
<link rel="icon" type="image/svg+xml" href="/_ui/logo.svg">
<link rel="stylesheet" href="/_ui/app.css">
{css}
<script type="module" src="/_ui/js/main.js"></script>
</head>
<body>
<noscript><p class="noscript">This page needs JavaScript to sign you in.</p></noscript>
<div id="app"></div>
</body>
</html>
"""


def install_ui(app: FastAPI, kit: Any, settings: Any) -> None:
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

    @app.get("/_ui/custom.css", include_in_schema=False)
    async def custom_css() -> Response:
        if custom is None or not custom.is_file():
            return Response(status_code=404)
        return FileResponse(custom, media_type="text/css", headers=NO_STORE)

    @app.get("/_ui/{path:path}", include_in_schema=False)
    async def asset(path: str) -> Response:
        target = (ASSETS / path).resolve()
        if not target.is_file() or ASSETS.resolve() not in target.parents:
            return Response(status_code=404)  # no path tricks out of the asset folder
        media = TYPES.get(target.suffix)
        if media is None:
            return Response(status_code=404)
        return FileResponse(target, media_type=media, headers={"Cache-Control": "no-cache"})

    @app.post("/_ui/qr", include_in_schema=False)
    async def qr_code(body: QrIn, principal: kit.UserSession) -> Response:
        """A QR code for an authenticator-app link, drawn here so no third party sees the secret."""
        if not body.uri.startswith("otpauth://totp/"):
            return JSONResponse({"error": {"code": "invalid_request"}}, status_code=422)
        # svg_inline() leaves out the namespace; shown as an <img>, a picture without it is not drawn
        buffer = io.BytesIO()
        segno.make(body.uri, error="m").save(
            buffer,
            kind="svg",
            scale=5,
            dark="#000",
            light="#fff",
            border=2,
            xmldecl=False,
            svgns=True,
            nl=False,
        )
        svg = buffer.getvalue().decode()
        return Response(svg, media_type="image/svg+xml", headers=NO_STORE)
