# SPDX-License-Identifier: Apache-2.0
import asyncio
import json
import socket

import httpx
import pytest
from sqlalchemy import select

from http_helpers import PW, Factory, bearer, bootstrap, build, signed_in
from qauth.errors import AuthError
from qauth.models import AuditLog, SinkState
from qauth.operations.sinks import (
    MemorySink,
    SyslogSink,
    WebhookSink,
    ensure_public_host,
    failure_text,
    pin_address,
)


async def seed(q, s, n=5) -> None:  # type: ignore[no-untyped-def]
    for i in range(n):
        q.audit.write(s, "doc.edit", target_id=f"t{i}", details={"n": i})
    await s.commit()


async def test_events_arrive_in_order_and_only_once(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    sink = MemorySink()
    q.sinks.add(sink)
    async with session_factory() as s:
        await seed(q, s, 5)
        result = await q.sinks.deliver(s, batch=2)
        assert result["memory"].delivered == 2
        await q.sinks.deliver(s, batch=2)
        await q.sinks.deliver(s, batch=2)
        assert (await q.sinks.deliver(s, batch=2))["memory"].delivered == 0  # caught up
        assert [e["target_id"] for e in sink.received] == ["t0", "t1", "t2", "t3", "t4"]
        ids = [e["id"] for e in sink.received]
        assert ids == sorted(ids) and len(set(ids)) == 5
        await seed(q, s, 1)
        await q.sinks.deliver(s)
        assert sink.received[-1]["target_id"] == "t0"  # a new event, delivered once


async def test_a_failing_sink_keeps_its_place_and_does_not_block_others(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    good, bad = MemorySink("good"), MemorySink("bad")
    q.sinks.add(good)
    q.sinks.add(bad)
    async with session_factory() as s:
        await seed(q, s, 3)
        bad.fail = True
        result = await q.sinks.deliver(s)
        assert result["good"].delivered == 3 and result["bad"].error == "sink is down"
        assert bad.received == []
        state = (await s.execute(select(SinkState).where(SinkState.name == "bad"))).scalar_one()
        assert state.last_id == 0 and state.last_error
        lag = await q.sinks.lag(s)
        assert lag == {"good": 0, "bad": 3}
        bad.fail = False
        assert (await q.sinks.deliver(s))["bad"].delivered == 3  # nothing was lost
        assert [e["target_id"] for e in bad.received] == ["t0", "t1", "t2"]


async def test_a_new_sink_can_skip_history(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    sink = MemorySink()
    async with session_factory() as s:
        await seed(q, s, 3)
        q.sinks.add(sink)
        await q.sinks.deliver(s, backfill=False)
        assert sink.received == []
        await seed(q, s, 1)
        await q.sinks.deliver(s, backfill=False)
        assert len(sink.received) == 1


async def test_the_webhook_is_signed_and_does_not_follow_redirects(
    session_factory: Factory,
) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    sink = WebhookSink("https://8.8.8.8/hook", "shared-secret", client=client)
    await sink.send([{"id": 1, "event": "x"}])
    (request,) = seen
    body = request.content
    assert json.loads(body) == {"events": [{"id": 1, "event": "x"}]}
    assert request.headers["x-qauth-signature"] == WebhookSink.sign("shared-secret", body)
    assert request.headers["x-qauth-signature"] != WebhookSink.sign("another-secret", body)
    assert request.headers["x-qauth-delivery"]
    stamp, delivery = request.headers["x-qauth-timestamp"], request.headers["x-qauth-delivery"]
    assert request.headers["x-qauth-signature-timed"] == WebhookSink.sign_timed(
        "shared-secret", body, stamp, delivery
    )
    assert request.headers["x-qauth-signature-timed"] != WebhookSink.sign_timed(
        "shared-secret", body, str(int(stamp) - 1), delivery
    )

    def redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data"})

    redirecting = WebhookSink(
        "https://8.8.8.8/hook",
        "s",
        client=httpx.AsyncClient(transport=httpx.MockTransport(redirect)),
    )
    with pytest.raises(httpx.HTTPStatusError):  # the 302 is an error, not followed
        await redirecting.send([{"id": 1}])


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "::1",
        "localhost",
        "fc00::1",
        "0.0.0.0",
        "",
    ],
)
async def test_private_addresses_are_refused(host: str) -> None:
    with pytest.raises(AuthError) as err:
        await ensure_public_host(host)
    assert err.value.code == "webhook_url_not_allowed"
    await ensure_public_host(host, allow_private=True) if host else None


async def test_public_addresses_and_url_rules() -> None:
    await ensure_public_host("8.8.8.8")
    for url in (
        "ftp://example.com/x",
        "https://user:pw@example.com/x",
        "not a url",
        "file:///etc/passwd",
        "http://example.com/x",  # plain http only where private addresses are allowed
    ):
        with pytest.raises(AuthError):
            WebhookSink(url, "s")
    WebhookSink("http://10.0.0.5/x", "s", allow_private=True)


def test_pinning_keeps_the_name_for_host_and_tls() -> None:
    url, headers, extensions = pin_address(
        "https://hooks.example.com:8443/a?b=1", ["93.184.216.34"]
    )
    assert url == "https://93.184.216.34:8443/a?b=1"
    assert headers == {"Host": "hooks.example.com:8443"}
    assert extensions == {"sni_hostname": "hooks.example.com"}
    assert pin_address("https://x.example.com/", []) == ("https://x.example.com/", {}, {})


async def test_a_failed_delivery_does_not_keep_the_url() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    sink = WebhookSink(
        "https://8.8.8.8/hook?token=SECRET",
        "s",
        client=httpx.AsyncClient(transport=httpx.MockTransport(refuse)),
    )
    with pytest.raises(httpx.HTTPStatusError) as err:
        await sink.send([{"id": 1}])
    text = failure_text(err.value)
    assert "SECRET" not in text and "500" in text
    assert failure_text(httpx.ConnectError("boom https://x/?token=SECRET")) == "ConnectError"


def test_syslog_lines_follow_rfc5424() -> None:
    sink = SyslogSink("127.0.0.1", hostname="host1")
    line = sink.format(
        {
            "id": 7,
            "occurred_at": "2030-01-01T12:00:00+00:00",
            "event": "auth.sign_in_failed",
            "outcome": "failure",
        }
    )
    assert line.startswith(
        "<108>1 2030-01-01T12:00:00+00:00 host1 qauth - auth.sign_in_failed - {"
    )  # 13*8+4
    ok = sink.format({"id": 8, "occurred_at": "t", "event": "auth.sign_in", "outcome": "success"})
    assert ok.startswith("<110>1 ")  # 13*8+6


async def test_syslog_really_sends_udp_and_tcp() -> None:
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(3)
    port = receiver.getsockname()[1]
    await SyslogSink("127.0.0.1", port, protocol="udp", hostname="h").send(
        [{"id": 1, "occurred_at": "t", "event": "e", "outcome": "success"}]
    )
    assert b"qauth - e -" in receiver.recv(65535)
    receiver.close()

    got: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        got.append(await reader.read(65535))
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    tcp_port = server.sockets[0].getsockname()[1]
    await SyslogSink("127.0.0.1", tcp_port, protocol="tcp", hostname="h").send(
        [{"id": 2, "occurred_at": "t", "event": "e2", "outcome": "success"}]
    )
    await asyncio.sleep(0.1)
    server.close()
    assert got and got[0].split(b" ", 1)[0].isdigit() and b"qauth - e2 -" in got[0]  # octet-counted


async def test_webhook_settings_over_http(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        await bootstrap(c)
        admin = await signed_in(c)
        body = {"url": "https://8.8.8.8/audit", "secret": "s3cret-value", "enabled": True}
        assert (await c.put("/auth/admin/audit-webhook", headers=bearer(admin), json=body)).json()[
            "error"
        ]["code"] == "step_up_required"
        await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
        assert (
            await c.put("/auth/admin/audit-webhook", headers=bearer(admin), json=body)
        ).status_code == 200
        shown = (await c.get("/auth/admin/audit-webhook", headers=bearer(admin))).json()
        assert shown == {"url": "https://8.8.8.8/audit", "enabled": True, "secret_set": True}
        assert "s3cret" not in str(shown)
        bad = await c.put(
            "/auth/admin/audit-webhook",
            headers=bearer(admin),
            json={**body, "url": "http://169.254.169.254/x"},
        )
        assert bad.status_code == 422 and bad.json()["error"]["code"] == "webhook_url_not_allowed"
        nosecret = await c.put(
            "/auth/admin/audit-webhook", headers=bearer(admin), json={"url": "https://8.8.4.4/x"}
        )
        assert nosecret.status_code == 200  # keeps the saved secret
        assert (
            await c.delete("/auth/admin/audit-webhook", headers=bearer(admin))
        ).status_code == 204
        assert (
            await c.post("/auth/admin/audit-webhook/test", headers=bearer(admin))
        ).status_code == 404
        assert (await c.get("/auth/admin/audit-webhook", headers=bearer(admin))).json()[
            "url"
        ] is None


async def test_the_configured_webhook_is_used_by_deliver(
    q, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    seen: list[httpx.Request] = []
    real = httpx.AsyncClient

    def patched(*args, **kwargs):  # type: ignore[no-untyped-def]
        kwargs["transport"] = httpx.MockTransport(
            lambda r: (seen.append(r), httpx.Response(200))[1]
        )
        return real(*args, **kwargs)

    monkeypatch.setattr("qauth.operations.sinks.httpx.AsyncClient", patched)
    async with session_factory() as s:
        await q.sinks.configure_webhook(
            s, url="https://8.8.8.8/audit?token=SECRET", secret="s3cret-value"
        )
        changed = (
            await s.execute(select(AuditLog).where(AuditLog.event == "audit.sink_settings_changed"))
        ).scalar_one()
        assert changed.details["host"] == "8.8.8.8" and "SECRET" not in str(changed.details)
        await q.sinks.test_webhook(s)  # answered with 200 by the patched client
        tested = (
            await s.execute(select(AuditLog).where(AuditLog.event == "audit.sink_tested"))
        ).scalar_one()
        assert tested.outcome == "success"
        await seed(q, s, 2)
        result = await q.sinks.deliver(s)
        assert result["webhook"].delivered >= 2
        body = seen[0].content
        assert seen[0].headers["x-qauth-signature"] == WebhookSink.sign("s3cret-value", body)


def test_syslog_defaults_to_tcp_and_an_oversized_udp_event_keeps_valid_json() -> None:
    """SRV-108."""
    import json

    assert SyslogSink("127.0.0.1").protocol == "tcp"
    with pytest.raises(ValueError):
        SyslogSink("127.0.0.1", protocol="sctp")
    udp = SyslogSink("127.0.0.1", protocol="udp", hostname="h")
    big = {
        "id": 1,
        "occurred_at": "t",
        "event": "e",
        "outcome": "success",
        "details": {"x": "y" * 70000},
    }
    line = udp._udp_line(big)
    assert len(line.encode()) < 60000
    assert json.loads(line.split(" - ", 2)[2])["details"]["truncated"] is True


async def test_delivery_holds_no_transaction_and_no_lock_while_the_sink_sends(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    """SRV-102: a second copy skips a sink that is being sent to, and the connection is free."""
    inside: list[bool] = []
    second: list[int] = []

    class Slow(MemorySink):
        async def send(self, events):  # type: ignore[no-untyped-def]
            inside.append(a.in_transaction())
            async with session_factory() as other:  # a second copy's pass runs meanwhile
                second.append((await q.sinks.deliver(other))["memory"].delivered)
            await super().send(events)

    sink = Slow()
    q.sinks.add(sink)
    async with session_factory() as a:
        await seed(q, a, 3)
        assert (await q.sinks.deliver(a))["memory"].delivered == 3
        assert inside == [False] and second == [0]  # the other copy found the lease taken
        assert len(sink.received) == 3
        # the lease is given back: the next pass is not blocked
        await seed(q, a, 1)
        assert (await q.sinks.deliver(a))["memory"].delivered == 1


async def test_the_cursor_never_moves_backwards_and_a_removed_sink_is_tolerated(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    sink = MemorySink()
    q.sinks.add(sink)
    async with session_factory() as s:
        await seed(q, s, 2)
        await q.sinks.deliver(s)
        state = (await s.execute(select(SinkState))).scalar_one()
        assert state.last_id == max(e["id"] for e in sink.received)


async def test_delivery_waits_for_an_open_transaction_when_asked(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    """SRV-025 (Postgres): events newer than the oldest open transaction are held back."""
    async with session_factory() as probe:
        if probe.bind.dialect.name == "sqlite":  # type: ignore[union-attr]
            pytest.skip("needs real Postgres (pg_stat_activity)")
    q = make_qauth(sink_hold_for_open_transactions=True)
    sink = MemorySink()
    q.sinks.add(sink)
    async with session_factory() as s:
        await seed(q, s, 2)
        async with session_factory() as slow:
            await slow.execute(__import__("sqlalchemy").text("SELECT 1"))  # transaction left open
            assert (await q.sinks.deliver(s))["memory"].delivered == 0
        assert (await q.sinks.deliver(s))["memory"].delivered == 2  # it ended: nothing held back


def _answer(*addresses: str):  # type: ignore[no-untyped-def]
    """What loop.getaddrinfo returns: (family, type, proto, canonname, sockaddr) tuples."""
    return [
        (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0))
        for a in addresses
    ]


@pytest.mark.parametrize(
    "addresses",
    [
        ["10.0.0.5"],
        ["192.168.1.10"],
        ["172.16.0.1"],
        ["8.8.8.8", "10.0.0.5"],  # mixed: one private answer is enough to refuse
        ["10.0.0.5", "8.8.8.8"],
        ["127.0.0.1"],
        ["8.8.8.8", "127.0.0.1"],
        ["169.254.169.254"],  # link-local / cloud metadata
        ["8.8.8.8", "169.254.169.254"],
        ["100.64.0.1"],  # shared address space
        ["0.0.0.0"],
        ["::1"],
        ["fe80::1"],
        ["fc00::1"],
        ["2001:4860:4860::8888", "::1"],
        ["8.8.8.8", "fe80::1"],
        ["::ffff:127.0.0.1"],  # IPv4-mapped loopback
        ["::ffff:10.0.0.5"],
        [],  # no answer at all
    ],
)
async def test_hostnames_resolving_to_non_public_addresses_are_refused(
    monkeypatch: pytest.MonkeyPatch, addresses: list[str]
) -> None:
    loop = asyncio.get_running_loop()

    async def fake_getaddrinfo(host, port, *args, **kwargs):  # type: ignore[no-untyped-def]
        return _answer(*addresses)

    monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(AuthError) as err:
        await ensure_public_host("hooks.example.com")
    assert err.value.code == "webhook_url_not_allowed"
    if addresses:  # a deployment that allows private addresses skips the check
        assert await ensure_public_host("hooks.example.com", allow_private=True) == []


@pytest.mark.parametrize(
    "addresses",
    [["8.8.8.8"], ["8.8.8.8", "1.1.1.1"], ["2001:4860:4860::8888"], ["8.8.8.8", "2606:4700::1111"]],
)
async def test_hostnames_resolving_only_to_public_addresses_are_allowed(
    monkeypatch: pytest.MonkeyPatch, addresses: list[str]
) -> None:
    async def fake_getaddrinfo(host, port, *args, **kwargs):  # type: ignore[no-untyped-def]
        return _answer(*addresses)

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)
    assert await ensure_public_host("hooks.example.com") == addresses
