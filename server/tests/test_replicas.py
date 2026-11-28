# SPDX-License-Identifier: Apache-2.0
"""Running several copies of one instance: Redis is mandatory, jobs take turns, a stopping copy drains."""

import asyncio

import httpx
import pytest
import uvicorn
from qauth_server.__main__ import Server
from qauth_server.app import create_app
from qauth_server.background import Workers
from qauth_server.settings import Settings, SettingsError

PG = "postgresql+asyncpg://u:p@db/qauth"


def env(**extra: str) -> dict[str, str]:
    return {"QAUTH_SECRET_KEY": "k" * 40, "QAUTH_DATABASE_URL": PG, **extra}


def test_a_replicated_instance_needs_redis_and_postgres() -> None:
    with pytest.raises(SettingsError, match="QAUTH_REDIS_URL"):
        Settings.from_env(env(QAUTH_REPLICATED="true"))
    with pytest.raises(SettingsError, match="Postgres"):
        Settings.from_env(
            env(
                QAUTH_REPLICATED="true",
                QAUTH_REDIS_URL="redis://r:6379/0",
                QAUTH_DATABASE_URL="sqlite+aiosqlite:///x.db",
            )
        )
    ok = Settings.from_env(env(QAUTH_REPLICATED="true", QAUTH_REDIS_URL="redis://r:6379/0"))
    assert (
        ok.replicated and ok.shutdown_delay == 5 and ok.shutdown_timeout == 25
    )  # a pause for the balancer
    quick = Settings.from_env(
        env(QAUTH_REPLICATED="true", QAUTH_REDIS_URL="redis://r:6379/0", QAUTH_SHUTDOWN_DELAY="0")
    )
    assert quick.shutdown_delay == 0
    single = Settings.from_env(env())  # one copy needs neither
    assert not single.replicated and single.shutdown_delay is None
    with pytest.raises(SettingsError, match="negative"):
        Settings.from_env(env(QAUTH_SHUTDOWN_TIMEOUT="-1"))


def local(tmp_path) -> Settings:  # type: ignore[no-untyped-def]
    return Settings.from_env(
        {
            "QAUTH_SECRET_KEY": "k" * 40,
            "QAUTH_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/s.db",
            "QAUTH_COOKIE_SECURE": "false",
            "QAUTH_BACKGROUND": "false",
            "QAUTH_AUTO_MIGRATE": "true",
            "QAUTH_UI": "false",
        }
    )


async def test_ready_says_when_to_send_requests_and_health_stays_up_while_draining(
    tmp_path,
) -> None:  # type: ignore[no-untyped-def]
    app = create_app(local(tmp_path))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        ok = await c.get("/auth/ready")
        assert ok.status_code == 200 and ok.json() == {"status": "ok"}
        assert ok.headers["cache-control"] == "no-store"
        app.state.draining = True
        draining = await c.get("/auth/ready")
        assert draining.status_code == 503 and draining.json() == {"status": "draining"}
        assert (
            await c.get("/auth/health")
        ).status_code == 200  # alive: let it finish what it holds


async def test_copies_take_turns_at_each_job(tmp_path) -> None:  # type: ignore[no-untyped-def]
    app = create_app(local(tmp_path))
    async with app.router.lifespan_context(app):
        q, factory = app.state.qauth, app.state.session_factory
        ran: list[str] = []

        def copy(take_turns: bool) -> Workers:
            w = Workers(q, factory, take_turns=take_turns)
            for name in ("_outbox", "_sinks", "_app_events", "_domains", "_maintenance"):

                async def job(name: str = name) -> None:
                    ran.append(name)

                setattr(w, name, job)
            return w

        a, b = copy(True), copy(True)
        a.start(), b.start()
        for _ in range(100):  # until every job has run, with a deadline
            if len(set(ran)) == 5:
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.2)  # long enough for a wrongly doubled run to show
        await asyncio.gather(a.stop(), b.stop())
        assert sorted(ran) == sorted(
            ["_outbox", "_sinks", "_app_events", "_domains", "_maintenance"]
        )  # once each, not twice

        ran.clear()
        c, d = copy(False), copy(False)  # one copy per instance: no claims, every job runs
        c.start(), d.start()
        for _ in range(100):
            if len(ran) >= 10:
                break
            await asyncio.sleep(0.05)
        await asyncio.gather(c.stop(), d.stop())
        assert len(ran) == 10


async def test_a_stop_signal_drains_first_and_then_stops() -> None:
    class Dummy:
        class state:
            draining = False

    app = Dummy()
    server = Server(uvicorn.Config(app, log_level="critical"), app, 1)  # type: ignore[arg-type]
    server.handle_exit(15, None)
    assert (
        app.state.draining is True and server.should_exit is False
    )  # told the balancer, still serving
    await asyncio.sleep(1.2)
    assert server.should_exit is True

    now = Dummy()
    now.state.draining = False
    immediate = Server(uvicorn.Config(now, log_level="critical"), now, 0)  # type: ignore[arg-type]
    immediate.handle_exit(15, None)
    assert immediate.should_exit is True


async def test_a_second_signal_while_draining_stops_at_once() -> None:
    class Dummy:
        class state:
            draining = False

    app = Dummy()
    server = Server(uvicorn.Config(app, log_level="critical"), app, 30)  # type: ignore[arg-type]
    server.handle_exit(15, None)
    assert server.should_exit is False
    server.handle_exit(2, None)
    assert server.should_exit is True


async def test_live_asks_no_database_and_ready_checks_the_schema_when_not_migrating(
    tmp_path,
) -> None:  # type: ignore[no-untyped-def]
    """OPS-007: /live is the process alone. OPS-008: without auto-migrate, /ready is 503 until the schema is current."""
    import dataclasses

    from sqlalchemy.ext.asyncio import create_async_engine

    from qauth.migrations import migrate

    settings = dataclasses.replace(local(tmp_path), auto_migrate=False)
    app = create_app(settings)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        assert (await c.get("/auth/live")).json() == {"status": "ok"}  # no tables exist yet
        behind = await c.get("/auth/ready")
        assert behind.status_code == 503 and behind.json() == {"status": "schema_outdated"}
        engine = create_async_engine(settings.database_url)
        await migrate(engine)
        await engine.dispose()
        app.state.draining = False
        # the check is cached for 10 seconds, so ask a fresh app
        fresh = create_app(settings)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=fresh), base_url="http://test"
    ) as c2:
        assert (await c2.get("/auth/ready")).status_code == 200


@pytest.mark.parametrize("auto_migrate", [False, True])
@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
async def test_a_database_ahead_of_this_copy_is_current_and_not_migrated(
    tmp_path, auto_migrate, backend
) -> None:  # type: ignore[no-untyped-def]
    """SRV-364: an older image on a newer schema (rolling update, rollback) answers /ready 200."""
    import dataclasses
    import os

    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    from qauth.migrations import migrate

    url = os.environ.get("QAUTH_TEST_POSTGRES_URL")
    settings = dataclasses.replace(local(tmp_path), auto_migrate=auto_migrate)
    if backend == "postgres":
        if not url:
            pytest.skip("no Postgres")
        settings = dataclasses.replace(settings, database_url=url)
    engine = create_async_engine(settings.database_url)
    async with engine.begin() as conn:
        if backend == "postgres":
            await conn.exec_driver_sql("DROP SCHEMA public CASCADE")
            await conn.exec_driver_sql("CREATE SCHEMA public")
    await migrate(engine)
    async with engine.begin() as conn:
        await conn.execute(text("UPDATE qauth_alembic_version SET version_num = '9999'"))
    app = create_app(settings)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        assert (await c.get("/auth/ready")).status_code == 200
    async with engine.connect() as conn:  # not touched
        assert (
            await conn.execute(text("SELECT version_num FROM qauth_alembic_version"))
        ).scalar_one() == "9999"
        await conn.execute(text("SELECT 1"))
    # a database behind still answers 503 when this copy does not migrate
    async with engine.begin() as conn:
        await conn.execute(text("UPDATE qauth_alembic_version SET version_num = '0001'"))
    if not auto_migrate:
        behind = create_app(settings)
        async with (
            behind.router.lifespan_context(behind),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=behind), base_url="http://test"
            ) as c,
        ):
            assert (await c.get("/auth/ready")).status_code == 503
    await engine.dispose()
