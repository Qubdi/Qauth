# SPDX-License-Identifier: Apache-2.0
"""Which websites may call the API from a browser (CORS), decided per app.

An app that builds its own sign-in screens as a web page on its own address (`https://app.example.com`)
calls QAuth's `/auth/*` from the browser. The browser only lets that page read the answers when QAuth
says so: an app lists the origins of its pages (`ProjectService.set_origins`), and this middleware
answers `Origin` headers from exactly those, for the API's own prefix only.

- Never a wildcard, and never `Access-Control-Allow-Credentials`: cookies do not cross origins here.
  A page keeps its tokens itself (the deployment returns the refresh token in the body, see
  `refresh_in_body`) and sends the access token in `Authorization`.
- QAuth's own pages (same origin) are not affected, and a request with no `Origin` is not a
  browser's page and passes untouched.
- An origin nobody lists gets no CORS headers, so a browser keeps the answer from the page.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

from starlette.types import ASGIApp, Message, Receive, Scope, Send

if TYPE_CHECKING:
    from ..app import Qauth

ALLOW_METHODS = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
ALLOW_HEADERS = "authorization, content-type, x-request-id"
EXPOSE_HEADERS = "retry-after, www-authenticate, x-request-id, x-qauth-api"
MAX_AGE = "600"


def request_origin(headers: Any, host: str, own: str | None) -> str | None:
    """The page's origin when a browser sent one that is not QAuth's own; else None."""
    raw = headers.get("origin")
    if raw is None:
        return None
    origin = raw.strip().rstrip("/").lower()
    if origin == own or urlsplit(origin).netloc == host.lower():
        return None
    return origin


class OriginsMiddleware:
    def __init__(
        self, app: ASGIApp, q: Qauth, factory: Callable[[], Any], prefix: str = "/auth"
    ) -> None:
        self.app, self.q, self.factory, self.prefix = app, q, factory, prefix.rstrip("/") + "/"

    def _own_origin(self) -> str | None:
        url = self.q.config.public_url
        if not url:
            return None
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}".lower()

    async def _allowed(self, origin: str) -> bool:
        async with self.factory() as session:
            return origin in await self.q.projects.allowed_origins(session)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(self.prefix):
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope["headers"]}
        raw = headers.get(b"origin")
        if raw is None:
            await self.app(scope, receive, send)
            return
        origin = raw.decode("latin-1").strip().rstrip("/").lower()
        host = (headers.get(b"host") or b"").decode("latin-1").lower()
        own = self._own_origin()
        if origin == own or urlsplit(origin).netloc == host:
            await self.app(scope, receive, send)  # QAuth's own pages
            return
        allowed = await self._allowed(origin)
        # SEC-155: a request that names its app (`?client_id=`) is judged by that app's own list
        named = parse_qs(scope.get("query_string", b"").decode("latin-1")).get("client_id")
        if allowed and named and scope["method"] != "OPTIONS":
            async with self.factory() as session:
                allowed = origin in await self.q.projects.origins_of(session, named[0])
        if scope["method"] == "OPTIONS" and b"access-control-request-method" in headers:
            if not allowed:
                body = json.dumps({"error": {"code": "origin_not_allowed"}}).encode()
                await send(
                    {
                        "type": "http.response.start",
                        "status": 403,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"vary", b"Origin"),
                            (b"content-length", str(len(body)).encode()),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
            await send(
                {
                    "type": "http.response.start",
                    "status": 204,
                    "headers": [
                        (b"access-control-allow-origin", origin.encode()),
                        (b"access-control-allow-methods", ALLOW_METHODS.encode()),
                        (b"access-control-allow-headers", ALLOW_HEADERS.encode()),
                        (b"access-control-max-age", MAX_AGE.encode()),
                        (b"vary", b"Origin"),
                        (b"content-length", b"0"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b""})
            return

        async def with_cors(message: Message) -> None:
            if message["type"] == "http.response.start":
                out = list(message.get("headers", []))
                out.append((b"vary", b"Origin"))
                if allowed:
                    out.append((b"access-control-allow-origin", origin.encode()))
                    out.append((b"access-control-expose-headers", EXPOSE_HEADERS.encode()))
                    out.append((b"cross-origin-resource-policy", b"cross-origin"))
                message["headers"] = out
            await send(message)

        await self.app(scope, receive, with_cors)
