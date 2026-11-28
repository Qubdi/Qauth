# SPDX-License-Identifier: Apache-2.0
"""A read replica for the heavy read-only admin queries: used only while its heartbeat is fresh."""

import os
import time

import httpx
import pytest
from qauth_server.app import create_app, engine_options
from qauth_server.replica import KEY, ReplicaMonitor
from qauth_server.settings import Settings, SettingsError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from qauth.migrations import migrate
from qauth.models import InstanceSetting

PW = "Correct-horse-battery-9"
PG = "postgresql+asyncpg://u:p@db/qauth"


def env(tmp_path, **extra: str) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {
        "QAUTH_SECRET_KEY": "k" * 40,
        "QAUTH_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/primary.db",
        "QAUTH_COOKIE_SECURE": "false",
        "QAUTH_BACKGROUND": "false",
        "QAUTH_AUTO_MIGRATE": "true",
        "QAUTH_UI": "false",
        "QAUTH_SETUP_TOKEN": "setup-token-123456-0123456789abcdef",
        "QAUTH_MFA_ADMINS_REQUIRED": "false",
        **extra,
    }


def test_the_replica_settings_are_checked() -> None:
    ok = Settings.from_env(
        {
            "QAUTH_SECRET_KEY": "k" * 40,
            "QAUTH_DATABASE_URL": PG,
            "QAUTH_REPLICA_DATABASE_URL": PG.replace("@db/", "@replica/"),
        }
    )
    assert ok.replica_database_url and ok.replica_max_lag == 5
    with pytest.raises(SettingsError, match="same kind of database"):
        Settings.from_env(
            {
                "QAUTH_SECRET_KEY": "k" * 40,
                "QAUTH_DATABASE_URL": PG,
                "QAUTH_REPLICA_DATABASE_URL": "sqlite+aiosqlite:///x.db",
            }
        )
    with pytest.raises(SettingsError, match="at least 1"):
        Settings.from_env(
            {"QAUTH_SECRET_KEY": "k" * 40, "QAUTH_DATABASE_URL": PG, "QAUTH_REPLICA_MAX_LAG": "0"}
        )
    assert (
        Settings.from_env(
            {"QAUTH_SECRET_KEY": "k" * 40, "QAUTH_DATABASE_URL": PG}
        ).replica_database_url
        is None
    )


def test_the_replicas_connections_are_read_only_and_the_primarys_are_not() -> None:
    settings = Settings.from_env({"QAUTH_SECRET_KEY": "k" * 40, "QAUTH_DATABASE_URL": PG})
    assert (
        engine_options(settings, read_only=True)["connect_args"]["server_settings"][
            "default_transaction_read_only"
        ]
        == "on"
    )
    assert (
        "default_transaction_read_only"
        not in engine_options(settings)["connect_args"]["server_settings"]
    )
    # DB-027: every Postgres engine carries the statement and idle-in-transaction limits
    assert (
        engine_options(settings)["connect_args"]["server_settings"]["statement_timeout"] == "60000"
    )


async def test_reports_come_from_the_replica_only_while_it_is_fresh(tmp_path) -> None:  # type: ignore[no-untyped-def]
    # the "replica" is a second database that only has what is written to it here: so which one answered is visible
    # in the number of people a report counts (the primary has one, the administrator; the replica has none)
    replica_url = f"sqlite+aiosqlite:///{tmp_path}/replica.db"
    replica_engine = create_async_engine(replica_url)
    await migrate(replica_engine)
    replica = async_sessionmaker(replica_engine, expire_on_commit=False)
    app = create_app(Settings.from_env(env(tmp_path, QAUTH_REPLICA_DATABASE_URL=replica_url)))
    monitor: ReplicaMonitor = app.state.monitor
    now = {"t": time.time()}
    monitor.clock = lambda: now["t"]
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c,
    ):
        monitor.interval = 3600  # the test decides when it probes
        await c.post(
            "/auth/bootstrap",
            json={
                "email": "root@example.com",
                "password": PW,
                "setup_token": "setup-token-123456-0123456789abcdef",
            },
        )
        token = (
            await c.post("/auth/login", json={"email": "root@example.com", "password": PW})
        ).json()["access_token"]
        auth = {"Authorization": f"Bearer {token}"}

        async def people() -> int:
            r = await c.get("/auth/admin/reports", headers=auth)
            assert r.status_code == 200, r.text
            return r.json()["people"]["total"]

        async def heartbeat(at: float) -> None:
            async with replica() as s:
                row = await s.get(InstanceSetting, KEY)
                if row is None:
                    s.add(InstanceSetting(key=KEY, value={"at": at}))
                else:
                    row.value = {"at": at}
                await s.commit()

        await monitor.probe()  # nothing has reached the replica yet
        assert monitor.state == "starting" and await people() == 1  # so the primary answers
        await heartbeat(now["t"])
        await monitor.probe()
        assert monitor.state == "ok" and monitor.healthy
        assert (
            await people() == 0
        )  # the replica answers (it has no people: that is how we can tell)
        # everything that is not a plain read still goes to the primary: the sign-in above worked, the session check too
        assert (await c.get("/auth/me", headers=auth)).status_code == 200
        health = (await c.get("/auth/admin/health", headers=auth)).json()
        assert health["replica"]["state"] == "ok" and health["replica"]["lag_seconds"] == 0

        now["t"] += (
            30  # the replica stops receiving: its newest heartbeat is 30 s old, the limit is 5
        )
        await monitor.probe()
        assert monitor.state == "lagging" and monitor.lag == pytest.approx(30)
        assert await people() == 1  # back to the primary
        assert (await c.get("/auth/admin/health", headers=auth)).json()["replica"][
            "state"
        ] == "lagging"

        await heartbeat(now["t"])  # it has caught up
        await monitor.probe()
        assert monitor.state == "ok" and await people() == 0

        real = monitor.replica

        def broken():  # type: ignore[no-untyped-def]
            raise ConnectionError("replica is gone")

        monitor.replica = broken  # type: ignore[assignment]
        await monitor.probe()
        assert monitor.state == "down" and await people() == 1  # unreachable: the primary
        monitor.replica = real
        await monitor.probe()
        assert monitor.state == "ok"
    await replica_engine.dispose()


async def test_one_copy_writes_the_heartbeat_and_the_others_see_it(tmp_path) -> None:  # type: ignore[no-untyped-def]
    app = create_app(
        Settings.from_env(
            env(tmp_path, QAUTH_REPLICA_DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path}/primary.db")
        )
    )
    async with app.router.lifespan_context(app):
        monitor: ReplicaMonitor = app.state.monitor
        monitor.interval = 3600
        await monitor.beat()
        await monitor.probe()  # the "replica" here is the primary itself: caught up by definition
        assert monitor.state == "ok" and monitor.lag is not None and monitor.lag < 5
        row_at = monitor.clock()
        await monitor.beat()
        async with app.state.session_factory() as s:
            stored = (await s.get(InstanceSetting, KEY)).value["at"]  # type: ignore[union-attr]
        assert stored == pytest.approx(row_at, abs=5)  # one row, updated in place


PG_URL = os.environ.get("QAUTH_TEST_POSTGRES_URL")


@pytest.mark.skipif(not PG_URL, reason="needs QAUTH_TEST_POSTGRES_URL")
async def test_on_postgres_a_write_sent_to_the_replicas_engine_fails() -> None:
    settings = Settings.from_env({"QAUTH_SECRET_KEY": "k" * 40, "QAUTH_DATABASE_URL": PG_URL})  # type: ignore[arg-type]
    engine = create_async_engine(PG_URL, **engine_options(settings, read_only=True))  # type: ignore[arg-type]
    async with engine.connect() as conn:
        assert (await conn.execute(text("SHOW default_transaction_read_only"))).scalar() == "on"
        with pytest.raises(Exception, match="read-only"):
            await conn.execute(text("CREATE TEMP TABLE should_not_exist (x int)"))
    await engine.dispose()


def test_lag_does_not_depend_on_the_two_hosts_agreeing_on_the_time() -> None:
    """SRV-063: the writer's timestamp is only an identifier; staleness is measured locally."""
    now = {"t": 1000.0}
    m = ReplicaMonitor.__new__(ReplicaMonitor)
    m.clock, m._seen = lambda: now["t"], None  # type: ignore[method-assign]
    # the primary's clock runs 500 s ahead of this host's: a naive difference would clamp to 0
    assert m._lag_of(1500.0) == 0.0
    now["t"] += 2
    assert m._lag_of(1502.0) == 0.0  # a new beat arrived: fresh
    now["t"] += 30
    assert m._lag_of(1502.0) == pytest.approx(30)  # the same beat for 30 s: the replica stalled
    # a replica that is already stale when we first look is not trusted
    m._seen = None
    assert m._lag_of(1.0) > 900
    now["t"] += 5
    assert m._lag_of(1.0) > 900
