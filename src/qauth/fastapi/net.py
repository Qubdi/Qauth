# SPDX-License-Identifier: Apache-2.0
"""Client address and request id, honoring X-Forwarded-For only from trusted proxies."""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Iterable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fastapi import Request

from ..config import RequestContext
from ..errors import AuthError

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class BodyLimit:
    """Pure ASGI middleware: a request to the auth routes whose body is larger than `limit`
    bytes is refused (413 `body_too_large`) before the route buffers it. A declared
    Content-Length is checked up front; a body without one (chunked) is counted as it is read."""

    def __init__(self, app: ASGIApp, *, limit: int, prefix: str) -> None:
        self.app, self.limit, self.prefix = app, limit, prefix.rstrip("/") + "/"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if scope["type"] != "http" or not (path + "/").startswith(self.prefix):
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > self.limit:
            await self._refuse(send)
            return
        seen = 0
        refused = False

        async def counted() -> Message:
            nonlocal seen, refused
            message = await receive()
            if message["type"] == "http.request" and not refused:
                seen += len(message.get("body", b""))
                if seen > self.limit:
                    # API-332, SRV-376: answer 413 here, then tell whoever reads that the client
                    # is gone; raising from `receive` surfaced as 400 or 500 higher up
                    refused = True
                    await self._refuse(send)
                    return {"type": "http.disconnect"}
            return message

        async def guarded(message: Message) -> None:
            if not refused:  # the route must not answer after the 413
                await send(message)

        await self.app(scope, counted, guarded)

    @staticmethod
    async def _refuse(send: Send) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b'{"error":{"code":"body_too_large"}}'})


# The version of the HTTP API's contract, sent as `X-Qauth-Api` on every answer under the prefix.
# It rises only for a breaking change (see docs/ERRORS.md, "Versioning").
API_VERSION = "1"


class NoStore:
    """Pure ASGI middleware: every answer under `prefix` that does not say how it may be cached
    gets `Cache-Control: no-store`, also one a route built itself (the router-level dependency
    only reaches the response FastAPI makes)."""

    def __init__(self, app: ASGIApp, *, prefix: str) -> None:
        self.app, self.prefix = app, prefix.rstrip("/") + "/"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not (scope.get("path", "") + "/").startswith(self.prefix):
            await self.app(scope, receive, send)
            return

        async def guarded(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                if not any(k.lower() == b"cache-control" for k, _ in headers):
                    headers.append((b"cache-control", b"no-store"))
                headers.append((b"x-qauth-api", API_VERSION.encode()))  # API-009
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, guarded)


async def read_capped(request: Request, limit: int) -> bytes:
    """The request body, refusing (413) anything over `limit` bytes while it is read."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise AuthError("body_too_large", status=413)
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise AuthError("body_too_large", status=413)
        chunks.append(chunk)
    return b"".join(chunks)


def parse_networks(values: Iterable[str]) -> list[Network]:
    return [ipaddress.ip_network(v, strict=False) for v in values]


def _in(ip: str, networks: list[Network]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in n for n in networks)


def client_ip(request: Request, trusted: list[Network]) -> str:
    """The caller's address. X-Forwarded-For is read right to left, skipping trusted proxies,
    and only when the direct peer is itself a trusted proxy."""
    peer = request.client.host if request.client else ""
    if not peer or not trusted or not _in(peer, trusted):
        return peer
    hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            continue
        if not _in(hop, trusted):
            return hop
    return peer


_REQUEST_ID = re.compile(r"[0-9a-fA-F-]{8,64}")  # hex or uuid; anything else is replaced


def _request_id(sent: str) -> str:
    """The caller's id when it looks like one (so logs and audit rows stay clean), else a new one."""
    return sent if _REQUEST_ID.fullmatch(sent) else uuid.uuid4().hex


DEVICE_COOKIES = ("__Host-qauth_device", "qauth_device")
_DEVICE = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
_COUNTRY = re.compile(r"^[A-Za-z]{2}$")


def device_of(request: Request, claimed: str | None = None) -> str:
    """The device id of a request: the cookie, else an id the client sent (an app with its own
    screens has no cookie). Anything that is not a well-formed id is no device."""
    for value in (claimed, *(request.cookies.get(n) for n in DEVICE_COOKIES)):
        if value and _DEVICE.fullmatch(value):
            return value
    return ""


def country_of(request: Request, header: str | None) -> str:
    value = (request.headers.get(header, "") if header else "").strip()
    return (
        value.upper()
        if _COUNTRY.fullmatch(value) and value.upper() not in ("XX", "ZZ", "T1")
        else ""
    )


def request_context(
    request: Request,
    trusted: list[Network],
    *,
    allow_unknown: bool = False,
    country_header: str | None = None,
) -> RequestContext:
    """Who is calling. A request with no client address (for example over a unix socket) would
    share one rate-limit key with every other such caller, so it is refused with 400 unless
    `allow_unknown_client_address` is on."""
    ip = client_ip(request, trusted)
    if not ip and not allow_unknown:
        raise AuthError("client_address_unknown", status=400)
    return RequestContext(
        ip=ip,
        user_agent=request.headers.get("user-agent", "")[:400],
        request_id=_request_id(request.headers.get("x-request-id", "")),
        device=device_of(request),
        country=country_of(request, country_header),
    )
