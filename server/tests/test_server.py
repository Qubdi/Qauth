# SPDX-License-Identifier: Apache-2.0
import asyncio

import httpx
import pytest
from qauth_server.app import create_app
from qauth_server.background import Workers, _every
from qauth_server.headers import CSP
from qauth_server.settings import Settings

PW = "Correct-horse-battery-9"


def settings(tmp_path, **extra: str) -> Settings:  # type: ignore[no-untyped-def]
    env = {
        "QAUTH_SECRET_KEY": "k" * 40,
        "QAUTH_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/server.db",
        "QAUTH_COOKIE_SECURE": "false",
        "QAUTH_BACKGROUND": "false",
        "QAUTH_AUTO_MIGRATE": "true",
        "QAUTH_UI": "false",
        "QAUTH_SETUP_TOKEN": "setup-token-123456-0123456789abcdef",
        **extra,
    }
    return Settings.from_env(env)


@pytest.fixture
async def client(tmp_path):  # type: ignore[no-untyped-def]
    app = create_app(settings(tmp_path))
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as c,
    ):
        c.app_ = app  # type: ignore[attr-defined]
        yield c


async def test_the_server_migrates_itself_and_answers(client) -> None:  # type: ignore[no-untyped-def]
    assert (await client.get("/auth/health")).json() == {"status": "ok"}
    config = (await client.get("/auth/config")).json()
    assert config["signup_mode"] == "invite_only" and config["email"] is False


async def test_the_first_admin_needs_the_setup_token(client) -> None:  # type: ignore[no-untyped-def]
    body = {"email": "root@example.com", "password": PW}
    assert (await client.post("/auth/bootstrap", json=body)).json()["error"][
        "code"
    ] == "setup_token_invalid"
    assert (
        await client.post(
            "/auth/bootstrap", json={**body, "setup_token": "setup-token-123456-0123456789abcdef"}
        )
    ).status_code == 201
    login = await client.post("/auth/login", json=body)
    assert login.status_code == 200 and login.json()["access_token"]


async def test_security_headers_are_on_every_response(client) -> None:  # type: ignore[no-untyped-def]
    for response in (
        await client.get("/auth/health"),
        await client.get("/nothing-here"),
        await client.post("/auth/login", json={}),
    ):
        h = response.headers
        assert (
            h["content-security-policy"].startswith(CSP)
            and "frame-ancestors 'none'" in CSP
            and "script-src 'self'" in CSP
        )
        assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
        assert (
            h["referrer-policy"] == "no-referrer"
            and h["cross-origin-opener-policy"] == "same-origin"
        )
        assert (
            "unsafe-inline" not in h["content-security-policy"]
            and "unsafe-eval" not in h["content-security-policy"]
        )
        assert "strict-transport-security" not in h  # plain-http test setup: cookie_secure is off


async def test_security_headers_are_also_on_a_crash_and_a_csrf_refusal(tmp_path) -> None:  # type: ignore[no-untyped-def]
    app = create_app(settings(tmp_path))

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("test crash")

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as c,
    ):
        crashed = await c.get("/boom")
        c.cookies.set("qauth_refresh", "x")  # a cookie without the CSRF header
        refused = await c.post("/auth/refresh")
    assert crashed.status_code == 500
    for r in (crashed, refused):
        assert r.headers["content-security-policy"].startswith(CSP)
        assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"]


async def test_hsts_is_sent_when_the_site_is_secure(tmp_path) -> None:  # type: ignore[no-untyped-def]
    app = create_app(settings(tmp_path, QAUTH_COOKIE_SECURE="true"))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test") as c,
    ):
        r = await c.get("/auth/health")
    assert "max-age=31536000" in r.headers["strict-transport-security"]


def test_a_bad_log_level_is_a_clear_settings_error(tmp_path) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(Exception, match="QAUTH_LOG_LEVEL"):
        settings(tmp_path, QAUTH_LOG_LEVEL="loud")
    assert settings(tmp_path, QAUTH_LOG_LEVEL="DEBUG").log_level == "debug"


async def test_api_docs_are_not_exposed(client) -> None:  # type: ignore[no-untyped-def]
    for path in ("/docs", "/redoc"):
        assert (await client.get(path)).status_code == 404


async def test_a_failing_job_never_stops_its_loop() -> None:
    stop, calls = asyncio.Event(), []

    async def job() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")  # the first run fails

    task = asyncio.create_task(_every("t", 0.01, job, stop))
    for _ in range(100):
        if len(calls) >= 3:
            break
        await asyncio.sleep(0.01)
    stop.set()
    await asyncio.wait_for(task, 1)  # stops promptly
    assert len(calls) >= 3


async def test_the_workers_do_their_jobs(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from qauth.email import MemoryMailer
    from qauth.operations.sinks import MemorySink

    app = create_app(settings(tmp_path, QAUTH_SINK_COMMIT_LAG_SECONDS="0"))
    q = app.state.qauth
    q.mailer, sink = MemoryMailer(), MemorySink()
    q.sinks.add(sink)
    async with app.router.lifespan_context(app):
        from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

        engine = create_async_engine(app.state.settings.database_url)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as s:
            await q.accounts.create_user(
                s, email="ann@example.com", password=PW
            )  # queues a verification email
        workers = Workers(q, factory)
        await workers._outbox()
        await workers._sinks()
        await workers._maintenance()
        assert [m.to for m in q.mailer.sent] == ["ann@example.com"]
        assert any(e["event"] == "user.created_by_admin" for e in sink.received)
        await engine.dispose()


async def test_the_workers_start_and_stop_cleanly(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    ran = asyncio.Event()

    async def outbox(self) -> None:  # type: ignore[no-untyped-def]
        ran.set()

    monkeypatch.setattr(Workers, "_outbox", outbox)
    app = create_app(settings(tmp_path, QAUTH_BACKGROUND="true"))
    async with app.router.lifespan_context(app):
        await asyncio.wait_for(ran.wait(), 5)  # a loop really ran one iteration
    # leaving the context stopped them without hanging or raising


async def test_no_public_schema_and_errors_still_carry_security_headers(tmp_path) -> None:  # type: ignore[no-untyped-def]
    app = create_app(settings(tmp_path))

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("boom")

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as c,
    ):
        assert (await c.get("/openapi.json")).status_code == 404
        crashed = await c.get("/boom")
    assert crashed.status_code == 500 and crashed.headers["x-frame-options"] == "DENY"


async def test_the_metrics_page_exists_only_with_a_token_and_answers_only_to_it(tmp_path) -> None:  # type: ignore[no-untyped-def]
    base = {
        "QAUTH_SECRET_KEY": "k" * 40,
        "QAUTH_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/m.db",
        "QAUTH_COOKIE_SECURE": "false",
        "QAUTH_BACKGROUND": "false",
        "QAUTH_AUTO_MIGRATE": "true",
    }
    token = "m" * 40
    with_token = create_app(Settings.from_env({**base, "QAUTH_METRICS_TOKEN": token}))
    async with (
        with_token.router.lifespan_context(with_token),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=with_token), base_url="http://test"
        ) as c,
    ):
        assert (await c.get("/metrics")).status_code == 401
        wrong = await c.get("/metrics", headers={"Authorization": "Bearer " + "x" * 40})
        assert wrong.status_code == 401 and wrong.headers["www-authenticate"] == "Bearer"
        ok = await c.get("/metrics", headers={"Authorization": f"Bearer {token}"})
        assert ok.status_code == 200 and "qauth_up 1" in ok.text
        assert ok.headers["content-type"].startswith("text/plain")
    without = create_app(
        Settings.from_env({**base, "QAUTH_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/n.db"})
    )
    async with (
        without.router.lifespan_context(without),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=without), base_url="http://test") as c,
    ):
        assert (
            "qauth_up"
            not in (await c.get("/metrics", headers={"Authorization": f"Bearer {token}"})).text
        )
    with pytest.raises(Exception, match="at least 32"):
        Settings.from_env({**base, "QAUTH_METRICS_TOKEN": "short"})


async def test_sqlite_connections_enforce_foreign_keys(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from qauth_server.app import sqlite_foreign_keys
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = sqlite_foreign_keys(create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/fk.db"))
    async with engine.connect() as conn:
        assert (await conn.execute(text("PRAGMA foreign_keys"))).scalar_one() == 1
    await engine.dispose()


async def test_csp_reports_are_taken_and_named_in_the_headers(client) -> None:  # type: ignore[no-untyped-def]
    """SEC-252."""
    r = await client.get("/auth/health")
    assert 'csp="/auth/csp-report"' in r.headers["reporting-endpoints"]
    assert "report-to csp" in r.headers["content-security-policy"]
    body = {
        "csp-report": {
            "effective-directive": "script-src",
            "blocked-uri": "https://evil.example/x.js?t=1",
        }
    }
    posted = await client.post("/auth/csp-report", json=body)
    assert posted.status_code == 204
    assert (await client.post("/auth/csp-report", content=b"junk")).status_code == 204


# ---- QAUTH_INIT_*: what a deployment wants made at start ----

INIT = {
    "QAUTH_OIDC_PROVIDER_ENABLED": "true",
    "QAUTH_PUBLIC_URL": "http://localhost:8080",
    "QAUTH_INIT_ADMIN_EMAIL": "root@example.com",
    "QAUTH_INIT_ADMIN_PASSWORD": PW,
    "QAUTH_INIT_APP_NAME": "QBase",
    "QAUTH_INIT_APP_CLIENT_ID": "qbase",
    "QAUTH_INIT_APP_REDIRECT_URIS": "http://localhost:8080/cb",
    "QAUTH_INIT_APP_LOGOUT_URIS": "http://localhost:8080/signed-out",
    "QAUTH_INIT_APP_ADMIN_EMAIL": "ann@example.com",
    "QAUTH_INIT_APP_ADMIN_PASSWORD": PW,
}


async def _started(tmp_path, **extra: str):  # type: ignore[no-untyped-def]
    app = create_app(settings(tmp_path, **extra))
    return app, httpx.ASGITransport(app=app)


async def test_init_makes_the_administrator_the_app_and_its_first_administrator(tmp_path) -> None:  # type: ignore[no-untyped-def]
    app, transport = await _started(tmp_path, **INIT)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as c,
    ):
        root = await c.post("/auth/login", json={"email": "root@example.com", "password": PW})
        assert root.status_code == 200 and root.json().get("access_token")
        # the chosen id is the app's id, and its first administrator signs in to it
        ann = await c.post(
            "/auth/login", json={"email": "ann@example.com", "password": PW, "client_id": "qbase"}
        )
        assert ann.status_code == 200 and ann.json().get("access_token")
        # ... and is not a person of QAuth's own
        assert (
            await c.post("/auth/login", json={"email": "ann@example.com", "password": PW})
        ).status_code == 401
        # no setup token is needed any more: the first administrator exists
        assert (await c.get("/auth/config")).json()["setup"] is False


async def test_init_is_safe_on_every_start_and_changes_nothing_that_exists(tmp_path) -> None:  # type: ignore[no-untyped-def]
    for password in (
        PW,
        "Another-passphrase-77!",
    ):  # the second start has a different password in its settings
        app, transport = await _started(
            tmp_path,
            **{
                **INIT,
                "QAUTH_INIT_ADMIN_PASSWORD": password,
                "QAUTH_INIT_APP_ADMIN_PASSWORD": password,
            },
        )
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://test") as c,
        ):
            apps = await c.post("/auth/login", json={"email": "root@example.com", "password": PW})
            assert apps.status_code == 200  # still the first password
            ann = await c.post(
                "/auth/login",
                json={"email": "ann@example.com", "password": PW, "client_id": "qbase"},
            )
            assert ann.status_code == 200


async def test_init_without_a_chosen_id_makes_one_app_and_finds_it_again(tmp_path) -> None:  # type: ignore[no-untyped-def]
    env = {k: v for k, v in INIT.items() if k != "QAUTH_INIT_APP_CLIENT_ID"}
    for _ in range(2):
        app, transport = await _started(tmp_path, **env)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://test") as c,
        ):
            root = (
                await c.post("/auth/login", json={"email": "root@example.com", "password": PW})
            ).json()
            listed = await c.get(
                "/auth/admin/oidc-clients",
                headers={"authorization": f"Bearer {root['access_token']}"},
            )
            assert [x["name"] for x in listed.json()] == [
                "QBase"
            ]  # not made again by the second start


async def test_init_stops_the_start_on_a_password_qauth_refuses(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from qauth.errors import AuthError

    app, _ = await _started(tmp_path, **{**INIT, "QAUTH_INIT_ADMIN_PASSWORD": "short"})
    with pytest.raises(AuthError):
        async with app.router.lifespan_context(app):
            pass
