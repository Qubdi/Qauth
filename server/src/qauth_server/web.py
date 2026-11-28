# SPDX-License-Identifier: Apache-2.0
"""The web service (`QAUTH_ROLE=web`): the pages and their files, with no database and no secret key.

The browser talks to this one address. The sign-in pages, `/_ui/*` files, `/admin`, `/account` and `/p`
pages are answered here; every other request (the JSON API under the prefix, OIDC, SCIM, `/metrics`
and the QR route) is forwarded to the API service (`QAUTH_API_URL`, a `QAUTH_ROLE=api` copy). Cookies,
CSRF and the content security policy keep working because the browser still sees one origin.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi.responses import JSONResponse
from starlette.background import BackgroundTask
from starlette.responses import StreamingResponse
from starlette.types import ASGIApp

from fastapi import FastAPI, Request, Response
from qauth.fastapi.net import client_ip, parse_networks

from .app import configure_logging
from .headers import SecurityHeadersMiddleware
from .settings import Settings
from .ui import install_ui

# hop-by-hop headers belong to one connection, so a proxy does not pass them on (RFC 9110 7.6.1)
HOP_BY_HOP = {
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
}
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
NO_STORE = {"Cache-Control": "no-store"}


def _down(code: str, status: int) -> JSONResponse:
    return JSONResponse({"error": {"code": code}}, status_code=status, headers=NO_STORE)


def create_web_app(settings: Settings) -> FastAPI:
    assert settings.api_url, "the web role needs QAUTH_API_URL"
    api_url = settings.api_url
    configure_logging(settings)
    trusted = parse_networks(
        settings.config.trusted_proxies
    )  # the proxies in front of this service, if any

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.client = httpx.AsyncClient(
            base_url=api_url,
            timeout=httpx.Timeout(60.0, connect=5.0),
            follow_redirects=False,  # a redirect is the browser's to follow, at the address the API chose
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
        )
        try:
            yield
        finally:
            await app.state.client.aclose()

    app = FastAPI(
        title="qauth-web",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
    )
    build = app.build_middleware_stack

    def build_with_headers() -> ASGIApp:
        return SecurityHeadersMiddleware(
            build(), hsts=settings.cookie_secure, report_path=f"{settings.prefix}/csp-report"
        )

    app.build_middleware_stack = build_with_headers  # type: ignore[method-assign]
    app.state.draining = False  # set when a stop signal arrives (see __main__.py)

    async def forward(request: Request) -> Response:
        client: httpx.AsyncClient = request.app.state.client
        headers = [
            (k, v)
            for k, v in request.headers.raw
            if k.lower() not in HOP_BY_HOP and k.lower() != b"x-forwarded-for"
        ]
        # one value: the caller as this service sees it (QAUTH_TRUSTED_PROXIES decides whether a forwarded header
        # from a proxy in front is believed); a forged header from anyone else is dropped, never passed on
        caller = client_ip(request, trusted)
        if caller:
            headers.append((b"x-forwarded-for", caller.encode()))
        upstream_request = client.build_request(
            request.method,
            request.url.path + (f"?{request.url.query}" if request.url.query else ""),
            headers=headers,
            content=request.stream() if request.method not in {"GET", "HEAD", "OPTIONS"} else None,
        )
        try:
            upstream = await client.send(upstream_request, stream=True)
        except httpx.TimeoutException:
            return _down("upstream_timeout", 504)
        except httpx.HTTPError:
            return _down("upstream_unavailable", 502)
        response = StreamingResponse(
            upstream.aiter_raw(),
            status_code=upstream.status_code,
            background=BackgroundTask(upstream.aclose),
        )
        # raw pairs: several Set-Cookie headers must stay several
        response.raw_headers = [
            (k, v) for k, v in upstream.headers.raw if k.lower() not in HOP_BY_HOP
        ]
        return response

    @app.get("/_ui/live", include_in_schema=False)
    async def live() -> Response:
        """The process answers; the API is not asked (a probe must not restart pages because the API is down)."""
        return JSONResponse({"status": "ok"}, headers=NO_STORE)

    @app.get("/_ui/ready", include_in_schema=False)
    async def ready(request: Request) -> Response:
        """200 while this copy should get requests: not draining and the API's own /ready answers 200."""
        if app.state.draining:
            return _down("draining", 503)
        try:
            r = await request.app.state.client.get(f"{settings.prefix}/ready", timeout=3.0)
        except httpx.HTTPError:
            return _down("upstream_unavailable", 503)
        return JSONResponse(
            {"status": "ok" if r.status_code == 200 else "api_not_ready"},
            status_code=r.status_code,
            headers=NO_STORE,
        )

    app.add_api_route(
        "/_ui/qr", forward, methods=["POST"], include_in_schema=False
    )  # needs a signed-in person: the API draws it
    install_ui(app, None, settings)
    app.add_api_route(
        "/{path:path}", forward, methods=METHODS, include_in_schema=False
    )  # last: the pages above win
    return app
