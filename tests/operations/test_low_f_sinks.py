# SPDX-License-Identifier: Apache-2.0
"""Audit Low fixes: SRV-037 (sink backoff), SRV-094 (try each checked address), SRV-108."""

from datetime import timedelta

import httpx
import pytest

from http_helpers import Factory
from qauth.operations import sinks as sinks_module
from qauth.operations.sinks import MemorySink, WebhookSink


async def seed(q, s, n=2) -> None:  # type: ignore[no-untyped-def]
    for i in range(n):
        q.audit.write(s, "doc.edit", target_id=f"t{i}")
    await s.commit()


async def test_a_sink_that_keeps_failing_backs_off_and_loses_nothing(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    now = {"t": None}
    q = make_qauth()
    base = q.clock()
    now["t"] = base
    q.clock = lambda: now["t"]  # type: ignore[assignment]
    sink = MemorySink("flaky")
    q.sinks.add(sink)
    sink.fail = True
    async with session_factory() as s:
        await seed(q, s)
        now["t"] = base + timedelta(minutes=5)  # past the commit lag
        calls = 0
        real = sink.send

        async def counting(events):  # type: ignore[no-untyped-def]
            nonlocal calls
            calls += 1
            await real(events)

        sink.send = counting  # type: ignore[method-assign]
        for _ in range(5):  # five passes in the same instant
            await q.sinks.deliver(s)
        assert calls == 2  # the first retry is immediate, then it waits
        now["t"] += timedelta(seconds=400)
        sink.fail = False
        assert (await q.sinks.deliver(s))["flaky"].delivered == 2  # nothing lost


async def test_webhook_tries_the_next_checked_address(monkeypatch: pytest.MonkeyPatch) -> None:
    async def two(host: str, *, allow_private: bool = False) -> list[str]:
        return ["8.8.8.8", "1.1.1.1"]

    monkeypatch.setattr(sinks_module, "ensure_public_host", two)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if "8.8.8.8" in str(request.url):
            raise httpx.ConnectError("unreachable")
        return httpx.Response(200)

    real = httpx.AsyncClient
    # SRV-371: the sink sends through post_capped (client.stream), so a real client on a mock transport
    monkeypatch.setattr(
        sinks_module.httpx,
        "AsyncClient",
        lambda *a, **k: real(transport=httpx.MockTransport(handler)),
    )
    await WebhookSink("https://hooks.example.com/x", "s").send([{"event": "x"}])
    assert [u.split("/")[2] for u in seen] == ["8.8.8.8", "1.1.1.1"]
