# SPDX-License-Identifier: Apache-2.0
"""Client address and request id, honoring X-Forwarded-For only from trusted proxies."""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Iterable

from fastapi import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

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
            await send(
                {
                    "type": "http.response.body",
                    "body": b'{"error":{"code":"body_too_large"}}',
                }
            )
            return
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.limit:
                    raise AuthError("body_too_large", status=413)
            return message

        await self.app(scope, counted, send)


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


def request_context(
    request: Request, trusted: list[Network], *, allow_unknown: bool = False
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
    )
