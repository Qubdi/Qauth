# SPDX-License-Identifier: Apache-2.0
"""Low findings of the C2-db group: PRIV-307/308/309, SRV-367/371, DB-328."""

import asyncio
import datetime as dt
import ipaddress
import ssl
import tempfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from http_helpers import PW, Factory
from qauth import RequestContext
from qauth.email import Mail, SmtpMailer
from qauth.models import EphemeralKey, ThrottleCounter
from qauth.operations.sinks import SyslogSink, WebhookSink

HOME = RequestContext(ip="198.51.100.1", user_agent="UA")


async def test_erasure_removes_throttle_counters_keyed_with_the_user_id(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """PRIV-307"""
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        other = await q.accounts.create_user(
            s, email="bob@example.com", password=PW, must_change_password=False
        )
        now = q.clock()
        for who in (user, other):
            for prefix in ("pwchange:", "mfa:", "stepup:", "selfdelete:", "pmfa:"):
                s.add(
                    ThrottleCounter(
                        key=f"{prefix}{who.id.hex}" + (":c_shop" if prefix == "pmfa:" else ""),
                        count=1,
                        window_start=now,
                    )
                )
            s.add(EphemeralKey(key=f"mfa-step:{who.id.hex}:5", expires_at=now))
        await s.commit()
        await q.privacy.delete_user(s, user.id)
        keys = set((await s.execute(select(ThrottleCounter.key))).scalars())
        marks = set((await s.execute(select(EphemeralKey.key))).scalars())
        assert all(user.id.hex not in k for k in keys | marks)
        assert len(keys) == 5 and len(marks) == 1  # the other person's are untouched


async def test_export_holds_idp_subject_session_origin_and_signal_counts(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """PRIV-308"""
    from qauth.models import AuthIdentity, KnownSignal, SsoProvider

    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        provider = SsoProvider(
            slug="okta",
            label="Okta",
            issuer="https://idp.example.com",
            client_id="c",
            client_secret_enc="x",
            created_at=q.clock(),
        )
        s.add(provider)
        await s.flush()
        s.add(
            AuthIdentity(
                user_id=user.id,
                provider_id=provider.id,
                subject="sub-123",
                email="a@idp",
                created_at=q.clock(),
            )
        )
        for kind, value in (("device", "d1"), ("device", "d2"), ("country", "c1")):
            s.add(KnownSignal(user_id=user.id, kind=kind, value_hash=value, last_success=q.clock()))
        await s.commit()
        data = await q.privacy.export_user(s, user.id)
        assert data["sign_in_providers"][0]["subject"] == "sub-123"
        session = data["sessions"][0]
        assert (
            session["auth_method"] == "password"
            and session["idp_sid"] is None
            and session["impersonator_id"] is None
        )
        assert data["known_signals"]["devices"] >= 2 and data["known_signals"]["countries"] == 1


async def test_metrics_counts_by_status_are_kept_for_30_seconds(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """DB-328: a scrape reuses the status counts; the health view stays fresh."""
    async with session_factory() as s:
        await q.accounts.create_user(s, email="a@example.com", password=PW)
        first = await q.ops.metrics(s)
        await q.accounts.create_user(s, email="b@example.com", password=PW)
        assert await q.ops.metrics(s) == first
        assert (await q.ops.health(s))["users"]["active"] == 2
        q.ops._status_counts_cache = None
        assert 'qauth_users{status="active"} 2' in await q.ops.metrics(s)


async def test_a_webhook_answer_is_read_capped_and_non_2xx_still_fails() -> None:
    """SRV-371: sent through post_capped; a huge reply is not buffered, a 500 raises as before."""
    big = httpx.Response(200, content=b"x" * 500_000)
    sink = WebhookSink(
        "https://8.8.8.8/hook",
        "s",
        client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: big)),
    )
    await sink.send([{"id": 1}])
    bad = WebhookSink(
        "https://8.8.8.8/hook",
        "s",
        client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500))),
    )
    with pytest.raises(httpx.HTTPStatusError):
        await bad.send([{"id": 1}])

    async def never(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        return httpx.Response(200)

    slow = WebhookSink(
        "https://8.8.8.8/hook",
        "s",
        timeout=0.2,
        client=httpx.AsyncClient(transport=httpx.MockTransport(never)),
    )
    with pytest.raises(asyncio.TimeoutError):
        await slow.send([{"id": 1}])


async def test_an_smtp_send_has_a_deadline_and_its_own_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SRV-367"""
    import threading
    import time

    names: list[str] = []

    def slow(self, mail):  # type: ignore[no-untyped-def]
        names.append(threading.current_thread().name)
        time.sleep(2)

    monkeypatch.setattr(SmtpMailer, "_send_blocking", slow)
    mailer = SmtpMailer("127.0.0.1", 25, "a@b.c")
    assert mailer._deadline() == 35.0
    monkeypatch.setattr(SmtpMailer, "_deadline", lambda self: 0.2)
    with pytest.raises(asyncio.TimeoutError):
        await mailer.send(Mail(to="x@y.z", subject="s", body="b"))
    assert names and names[0].startswith("qauth-smtp")


def _self_signed(directory: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "c.pem", directory / "k.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


async def test_syslog_over_tls_reaches_a_tls_server_and_refuses_an_untrusted_one() -> None:
    """PRIV-309"""
    with tempfile.TemporaryDirectory() as d:
        cert, key = _self_signed(Path(d))
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(cert, key)
        got: list[bytes] = []

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            got.append(await reader.read(-1))
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx)
        port = server.sockets[0].getsockname()[1]
        client_ctx = ssl.create_default_context(cafile=str(cert))
        event = {
            "id": 1,
            "occurred_at": "2030-01-01T00:00:00+00:00",
            "event": "auth.sign_in",
            "outcome": "success",
        }
        async with server:
            await SyslogSink("127.0.0.1", port, hostname="h", tls=client_ctx).send([event])
            for _ in range(100):
                if got:
                    break
                await asyncio.sleep(0.05)
            assert b"auth.sign_in" in got[0]
            with pytest.raises(ssl.SSLError):  # the default context does not trust the test CA
                await SyslogSink("127.0.0.1", port, hostname="h", tls=True).send([event])
    with pytest.raises(ValueError):
        SyslogSink("127.0.0.1", protocol="udp", tls=True)
