# SPDX-License-Identifier: Apache-2.0
"""Client address and request id, honoring X-Forwarded-For only from trusted proxies."""

from __future__ import annotations

import ipaddress
import logging
import re
import uuid
from collections.abc import Iterable

from fastapi import Request

from ..config import RequestContext

log = logging.getLogger("qauth.net")
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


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


_warned = False


def _warn_no_address() -> None:
    global _warned
    if not _warned:
        _warned = True
        log.warning(
            "a request arrived without a client address; every such caller shares one rate-limit "
            "key. Check the proxy setup (trusted_proxies) or the socket the server listens on."
        )


def request_context(request: Request, trusted: list[Network]) -> RequestContext:
    ip = client_ip(request, trusted)
    if not ip:
        _warn_no_address()
    return RequestContext(
        ip=ip,
        user_agent=request.headers.get("user-agent", "")[:400],
        request_id=_request_id(request.headers.get("x-request-id", "")),
    )
