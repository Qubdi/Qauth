# SPDX-License-Identifier: Apache-2.0
"""SRV-370: the in-flight cap answers 503 to ordinary requests and never to the probes."""

from __future__ import annotations

import asyncio

from qauth_server.limiter import ConcurrencyLimit


async def _run(app: ConcurrencyLimit, path: str) -> int:
    sent: list[dict] = []

    async def send(m: dict) -> None:
        sent.append(m)

    async def receive() -> dict:
        return {"type": "http.request"}

    await app({"type": "http", "path": path}, receive, send)
    return sent[0]["status"]


def test_probes_pass_when_saturated_and_others_get_503() -> None:
    gate = asyncio.Event()

    async def inner(scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["path"] == "/slow":
            await gate.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def go() -> list[int]:
        app = ConcurrencyLimit(inner, 1)
        slow = asyncio.create_task(_run(app, "/slow"))
        await asyncio.sleep(0)
        out = [await _run(app, "/x"), await _run(app, "/auth/live"), await _run(app, "/auth/ready")]
        gate.set()
        out.append(await slow)
        out.append(await _run(app, "/x"))  # the slot is free again
        return out

    assert asyncio.run(go()) == [503, 200, 200, 200, 200]


def test_probes_follow_the_configured_prefix() -> None:
    """SRV-375"""

    async def inner(scope, receive, send):  # type: ignore[no-untyped-def]
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def go() -> list[int]:
        app = ConcurrencyLimit(inner, 0, "/id")  # no free slot: only the probes get through
        return [
            await _run(app, "/id/live"),
            await _run(app, "/id/ready"),
            await _run(app, "/auth/live"),
        ]

    assert asyncio.run(go()) == [200, 200, 503]
