# SPDX-License-Identifier: Apache-2.0
import re

import httpx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from fastapi import FastAPI
from http_helpers import PW, Factory, bearer, bootstrap, build, login, make_user, signed_in
from qauth.email import MemoryMailer
from qauth.fastapi import AuthKit
from qauth.models import Realm
from qauth.operations.sinks import MemorySink
from qauth.stores.factory import build_stores

DEAD = "redis://127.0.0.1:1/0"


async def test_status_ok_without_redis(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        assert await q.ops.status(s) == "ok"
        health = await q.ops.health(s)
        assert health["status"] == "ok" and health["redis"] == "disabled"


async def test_status_degraded_when_redis_is_down_but_still_serving(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q.stores = build_stores(DEAD)
    async with session_factory() as s:
        assert await q.ops.status(s) == "degraded"
        health = await q.ops.health(s)
        assert health["status"] == "degraded" and health["redis"] == "down"
        await q.accounts.create_user(s, email="a@example.com", password=PW)  # logins still work


async def test_status_down_when_the_database_is_unreachable(q) -> None:  # type: ignore[no-untyped-def]
    engine = create_async_engine("sqlite+aiosqlite:////nonexistent-directory/x.db")
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        assert await q.ops.status(s) == "down"
        assert await q.ops.health(s) == {"status": "down"}
        assert "qauth_up 0" in await q.ops.metrics(s)
    await engine.dispose()


async def test_health_reports_what_an_operator_needs(
    make_qauth, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(mailer=MemoryMailer())
    q.sinks.add(MemorySink("siem"))
    async with session_factory() as s:
        await q.keys.ring(s)
        await q.accounts.create_user(
            s, email="a@example.com", password=PW, must_change_password=False
        )
        off = await q.accounts.create_user(s, email="b@example.com", password=PW)
        await q.accounts.disable_user(s, off.id)
        await q.sessions.login(s, email="a@example.com", password=PW)
        for _ in range(2):
            try:
                await q.sessions.login(s, email="a@example.com", password="wrong wrong wrong")
            except Exception:  # noqa: BLE001, S110
                pass
        clock.advance(hours=3)
        h = await q.ops.health(s)
        assert h["users"] == {"active": 1, "disabled": 1}
        assert h["sessions_active"] == 1
        assert h["email"]["enabled"] is True and h["email"]["outbox"] == {"pending": 2}
        assert h["email"]["oldest_pending_seconds"] == 3 * 3600
        assert h["signing_key_age_days"] == 0 and h["audit_rows"] > 0
        assert h["failed_sign_ins_last_hour"] == 0  # they were three hours ago
        assert h["audit_sink_lag"] == {} or "siem" in h["audit_sink_lag"]
        await q.sinks.deliver(s)
        assert (await q.ops.health(s))["audit_sink_lag"] == {"siem": 0}


async def test_metrics_are_valid_prometheus_text(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await q.accounts.create_user(s, email="a@example.com", password=PW, send_verification=False)
        text = await q.ops.metrics(s)
    sample = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})? -?[0-9.]+$")
    for line in text.strip().splitlines():
        assert line.startswith("# ") or sample.match(line), line
    assert 'qauth_users{status="active"} 1' in text and "qauth_up 1" in text
    assert text.count("# TYPE") == text.count("# HELP") >= 8


async def test_http_health_and_metrics(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        assert (await c.get("/auth/health")).json() == {"status": "ok"}  # public and minimal
        await bootstrap(c)
        await make_user(c, "plain@example.com", must_change_password=False)
        plain, admin = await signed_in(c, "plain@example.com"), await signed_in(c)
        assert (await c.get("/auth/admin/health", headers=bearer(plain))).status_code == 403
        assert (await c.get("/auth/admin/metrics", headers=bearer(plain))).status_code == 403
        detail = (await c.get("/auth/admin/health", headers=bearer(admin))).json()
        assert detail["status"] == "ok" and detail["users"]["active"] == 2
        metrics = await c.get("/auth/admin/metrics", headers=bearer(admin))
        assert (
            metrics.headers["content-type"].startswith("text/plain")
            and "qauth_users" in metrics.text
        )
        assert "password" not in metrics.text and "@" not in metrics.text  # no personal data
        assert (await login(c, "plain@example.com")).status_code == 200


async def test_http_health_is_503_when_the_database_is_down(q) -> None:  # type: ignore[no-untyped-def]
    engine = create_async_engine("sqlite+aiosqlite:////nonexistent-directory/x.db")
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def get_session():  # type: ignore[no-untyped-def]
        async with maker() as session:
            yield session

    app = FastAPI()
    AuthKit(q, get_session, cookie_secure=False).install(app)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        r = await c.get("/auth/health")
    assert r.status_code == 503 and r.json() == {"status": "down"}
    await engine.dispose()


async def test_metrics_have_a_series_per_pool_and_no_personal_data(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url="https://id.example.com")
    async with session_factory() as s:
        client, _ = await q.oidc.create_client(
            s, name="Shop", redirect_uris=["https://shop.example.com/cb"]
        )
        realm = client.realm_id
        slug = (await s.get(Realm, realm)).slug
        await q.accounts.create_user(
            s, email="ann.private@example.com", password="Correct-horse-battery-9", realm_id=realm
        )
        await q.keys.ring(s, realm)
        text = await q.ops.metrics(s)
    assert f'qauth_pool_users{{pool="{slug}",status="active"}} 1' in text
    assert f'qauth_pool_signing_key_age_days{{pool="{slug}"}}' in text
    assert "qauth_app_events_oldest_pending_seconds 0" in text
    assert "ann.private" not in text and "@" not in text


async def test_pool_series_are_kept_for_a_short_while(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    """SRV-106: scraping twice in a row does not scan the pools twice."""
    import time

    q = make_qauth(oidc_provider_enabled=True, public_url="https://id.example.com")
    async with session_factory() as s:
        client, _ = await q.oidc.create_client(
            s, name="Shop", redirect_uris=["https://shop.example.com/cb"]
        )
        slug = (await s.get(Realm, client.realm_id)).slug
        first = await q.ops.metrics(s)
        assert f'qauth_pool_users{{pool="{slug}",status="active"}}' not in first
        await q.accounts.create_user(
            s, email="ann@example.com", password="Correct-horse-battery-9", realm_id=client.realm_id
        )
        assert (
            'status="active"} 1' not in (await q.ops.metrics(s)).split("qauth_pool_users")[1][:80]
        )
        stamp, series = q.ops._pool_series
        q.ops._pool_series = (stamp - 31, series)  # time passes
        assert f'qauth_pool_users{{pool="{slug}",status="active"}} 1' in await q.ops.metrics(s)
        assert time.monotonic() - q.ops._pool_series[0] < 30
