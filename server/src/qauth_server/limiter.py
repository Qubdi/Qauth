# SPDX-License-Identifier: Apache-2.0
"""In-flight request cap that leaves the health probes alone (SRV-077, SRV-370).

uvicorn's own `limit_concurrency` answers 503 before the app runs, so a saturated process also
failed `/auth/live` and `/auth/ready` and an orchestrator restarted a busy but healthy copy. This
wrapper counts requests itself and lets the probe paths through."""

from __future__ import annotations

from typing import Any

_BODY = b"Service Unavailable"
_HEADERS = [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", b"19")]


class ConcurrencyLimit:
    def __init__(self, app: Any, limit: int, prefix: str = "/auth") -> None:
        self.app, self.limit, self.active = app, limit, 0
        # SRV-375: the probes live under the configured API prefix, not always /auth
        self.probes = frozenset({f"{prefix}/live", f"{prefix}/ready"})

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("path") in self.probes:
            await self.app(scope, receive, send)
            return
        if self.active >= self.limit:
            await send({"type": "http.response.start", "status": 503, "headers": _HEADERS})
            await send({"type": "http.response.body", "body": _BODY})
            return
        self.active += 1
        try:
            await self.app(scope, receive, send)
        finally:
            self.active -= 1
