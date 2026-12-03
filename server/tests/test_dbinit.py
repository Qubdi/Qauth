# SPDX-License-Identifier: Apache-2.0
"""QAUTH_DB_PROVISION: the login and database QAuth runs as, made at start (dbinit.py).

The cases that need a database run against the Postgres of QAUTH_TEST_POSTGRES_URL, whose login must be a superuser
(scripts/test-services.sh and CI use `postgres`); every login and database a test makes has a name of its own and is
dropped afterwards."""

import asyncio
import logging
import os
import traceback
import uuid
from collections.abc import AsyncIterator

import httpx
import pytest
from qauth_server.app import create_app
from qauth_server.dbinit import DbInitError, _why, provision
from qauth_server.settings import Settings
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

PG_URL = os.environ.get("QAUTH_TEST_POSTGRES_URL")
needs_postgres = pytest.mark.skipif(not PG_URL, reason="needs QAUTH_TEST_POSTGRES_URL")
# a password with every kind of character that has to be escaped in a URL or quoted in SQL
AWKWARD = "p@ss:w/x'y\"z%1 ?#&=+"


def test_the_reason_of_a_failure_is_the_drivers_message_and_nothing_else() -> None:
    class Driver(Exception):
        pass

    statement = "CREATE ROLE qauth LOGIN PASSWORD 'Sup3rSecret'"
    orig = Driver(
        "<class 'asyncpg.exceptions.InsufficientPrivilegeError'>: permission denied\nDETAIL: x"
    )
    assert _why(DBAPIError(statement, {}, orig)) == "permission denied"
    assert (
        _why(ConnectionRefusedError(111, "Connect call failed"))
        == "[Errno 111] Connect call failed"
    )
    assert _why(TimeoutError()) == "TimeoutError"


class Cluster:
    """The test Postgres as its superuser: makes names, and drops what was made."""

    def __init__(self) -> None:
        assert PG_URL
        self.url = make_url(PG_URL)
        self.engine = create_async_engine(PG_URL, poolclass=NullPool, isolation_level="AUTOCOMMIT")
        self.names: list[str] = []

    def name(self, prefix: str = "qp") -> str:
        name = f"{prefix}_{uuid.uuid4().hex[:10]}"
        self.names.append(name)
        return name

    def settings(
        self, login: str, password: str, database: str, *, admin: str | None = None, **extra: str
    ) -> Settings:
        target = self.url.set(username=login, password=password, database=database)
        return Settings.from_env(
            {
                "QAUTH_SECRET_KEY": "k" * 40,
                "QAUTH_DATABASE_URL": target.render_as_string(hide_password=False),
                "QAUTH_DB_PROVISION": "true",
                "QAUTH_DB_ADMIN_URL": admin or PG_URL or "",
                **extra,
            }
        )

    def target(self, login: str, password: str, database: str) -> str:
        return self.url.set(username=login, password=password, database=database).render_as_string(
            hide_password=False
        )

    async def run(self, sql: str) -> None:
        async with self.engine.connect() as conn:
            await conn.exec_driver_sql(sql)

    async def scalar(self, sql: str, **params: object) -> object:
        async with self.engine.connect() as conn:
            return (await conn.execute(text(sql), params)).scalar_one_or_none()

    async def connects(self, login: str, password: str, database: str) -> str | None:
        """Who the server says it is, when it is signed in to as the login; None when that is refused."""
        engine = create_async_engine(self.target(login, password, database), poolclass=NullPool)
        try:
            async with engine.connect() as conn:
                return (await conn.execute(text("SELECT current_user"))).scalar_one()
        except (DBAPIError, OSError):
            return None
        finally:
            await engine.dispose()

    async def owner(self, database: str) -> object:
        return await self.scalar(
            "SELECT r.rolname FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE d.datname = :d",
            d=database,
        )

    async def count(self, login: str, database: str) -> tuple[object, object]:
        roles = await self.scalar("SELECT count(*) FROM pg_roles WHERE rolname = :n", n=login)
        databases = await self.scalar(
            "SELECT count(*) FROM pg_database WHERE datname = :n", n=database
        )
        return roles, databases

    async def drop(self) -> None:
        for name in self.names:  # databases first: a login that owns one cannot be dropped
            await self.run(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        for name in self.names:
            if await self.scalar("SELECT 1 FROM pg_roles WHERE rolname = :n", n=name):
                await self.run(f'DROP OWNED BY "{name}"')
                await self.run(f'DROP ROLE "{name}"')
        await self.engine.dispose()


@pytest.fixture
async def cluster() -> AsyncIterator[Cluster]:
    c = Cluster()
    try:
        yield c
    finally:
        await c.drop()


@needs_postgres
async def test_it_makes_the_login_and_the_database_it_owns(cluster: Cluster) -> None:
    login, database = cluster.name(), cluster.name()
    await provision(cluster.settings(login, AWKWARD, database))
    assert await cluster.connects(login, AWKWARD, database) == login
    assert await cluster.owner(database) == login
    assert await cluster.connects(login, "wrong", database) is None


@needs_postgres
async def test_names_keep_their_case_because_they_are_quoted(cluster: Cluster) -> None:
    login, database = cluster.name("Qp_Mixed"), cluster.name("Qp_Mixed")
    await provision(cluster.settings(login, "pw-1", database))
    assert await cluster.connects(login, "pw-1", database) == login
    assert await cluster.count(login, database) == (1, 1)


@needs_postgres
async def test_a_second_start_changes_nothing(cluster: Cluster, caplog) -> None:  # type: ignore[no-untyped-def]
    login, database = cluster.name(), cluster.name()
    settings = cluster.settings(login, "pw-1", database)
    await provision(settings)
    with caplog.at_level(logging.INFO, logger="qauth.dbinit"):
        await provision(settings)
    assert await cluster.count(login, database) == (1, 1)
    assert await cluster.connects(login, "pw-1", database) == login
    assert "already exists" in caplog.text and "made the database" not in caplog.text


@needs_postgres
async def test_a_login_that_exists_gets_the_password_the_settings_name(cluster: Cluster) -> None:
    login, database = cluster.name(), cluster.name()
    await provision(cluster.settings(login, "first", database))
    await provision(cluster.settings(login, "second", database))
    assert await cluster.connects(login, "second", database) == login
    assert await cluster.connects(login, "first", database) is None


@needs_postgres
async def test_copies_starting_together_make_it_once(cluster: Cluster) -> None:
    login, database = cluster.name(), cluster.name()
    settings = cluster.settings(login, "pw-1", database)
    await asyncio.gather(*(provision(settings) for _ in range(6)))
    assert await cluster.count(login, database) == (1, 1)
    assert await cluster.connects(login, "pw-1", database) == login


@needs_postgres
async def test_a_database_that_exists_with_another_owner_is_left_alone(
    cluster: Cluster,
    caplog,  # type: ignore[no-untyped-def]
) -> None:
    login, database = cluster.name(), cluster.name()
    await cluster.run(f'CREATE DATABASE "{database}"')  # owned by the test's superuser
    owner = await cluster.owner(database)
    with caplog.at_level(logging.WARNING, logger="qauth.dbinit"):
        await provision(cluster.settings(login, "pw-1", database))
    assert await cluster.owner(database) == owner != login
    assert "belongs to" in caplog.text and "left as it is" in caplog.text


@needs_postgres
async def test_a_login_that_is_a_superuser_keeps_its_password(
    cluster: Cluster,
    caplog,  # type: ignore[no-untyped-def]
) -> None:
    login, database = cluster.name(), cluster.name()
    await cluster.run(f"CREATE ROLE \"{login}\" SUPERUSER LOGIN PASSWORD 'original'")
    with caplog.at_level(logging.WARNING, logger="qauth.dbinit"):
        await provision(cluster.settings(login, "other", database))
    assert await cluster.connects(login, "original", database) == login
    assert await cluster.connects(login, "other", database) is None
    assert "is a superuser" in caplog.text


@needs_postgres
async def test_when_the_admin_login_is_the_login_its_password_is_not_touched(
    cluster: Cluster,
) -> None:
    admin, database = cluster.name(), cluster.name()
    await cluster.run(f"CREATE ROLE \"{admin}\" LOGIN CREATEDB PASSWORD 'admin-pw'")
    # QAUTH_DATABASE_URL names the same login as QAUTH_DB_ADMIN_URL, with a password that is not its own
    settings = cluster.settings(
        admin, "something-else", database, admin=cluster.target(admin, "admin-pw", "postgres")
    )
    await provision(settings)
    assert await cluster.connects(admin, "admin-pw", database) == admin
    assert await cluster.owner(database) == admin


@needs_postgres
async def test_a_wrong_admin_password_stops_the_start_with_the_reason(cluster: Cluster) -> None:
    login, database = cluster.name(), cluster.name()
    bad = cluster.url.set(password="not-the-password").render_as_string(hide_password=False)
    with pytest.raises(
        DbInitError, match="QAUTH_DB_ADMIN_URL: .*password authentication failed"
    ) as e:
        await provision(cluster.settings(login, "Sup3rSecret", database, admin=bad))
    assert "Sup3rSecret" not in str(e.value) and "not-the-password" not in str(e.value)
    assert await cluster.count(login, database) == (0, 0)


@needs_postgres
async def test_an_admin_that_may_not_make_them_is_told_so_without_the_password(
    cluster: Cluster,
) -> None:
    login, database, weak = cluster.name(), cluster.name(), cluster.name("qp_weak")
    await cluster.run(f"CREATE ROLE \"{weak}\" LOGIN PASSWORD 'weak-pw'")
    settings = cluster.settings(
        login, "Sup3rSecret", database, admin=cluster.target(weak, "weak-pw", "postgres")
    )
    with pytest.raises(DbInitError, match="permission denied") as e:
        await provision(settings)
    message = str(e.value)
    assert "CREATEDB and CREATEROLE" in message and "Sup3rSecret" not in message
    # nor in the traceback a log would print: SQLAlchemy's own message for this error quotes the CREATE ROLE statement,
    # so the error is raised `from None` and the traceback leaves it out
    printed = "".join(traceback.format_exception(e.value))
    assert "Sup3rSecret" not in printed and "[SQL:" not in printed
    assert await cluster.count(login, database) == (0, 0)


@needs_postgres
async def test_a_login_with_createdb_and_createrole_is_enough(cluster: Cluster) -> None:
    admin, login, database = cluster.name("qp_adm"), cluster.name(), cluster.name()
    await cluster.run(f"CREATE ROLE \"{admin}\" LOGIN CREATEDB CREATEROLE PASSWORD 'adm-pw'")
    await provision(
        cluster.settings(login, "pw-1", database, admin=cluster.target(admin, "adm-pw", "postgres"))
    )
    assert await cluster.connects(login, "pw-1", database) == login
    assert await cluster.owner(database) == login
    # the right to become the login was lent for the one statement and taken back
    lent = await cluster.scalar(
        "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
        "JOIN pg_roles a ON a.oid = m.member WHERE r.rolname = :login AND a.rolname = :admin AND m.set_option",
        login=login,
        admin=admin,
    )
    assert lent == 0
    await provision(  # a second start has nothing to make, and so lends nothing
        cluster.settings(login, "pw-1", database, admin=cluster.target(admin, "adm-pw", "postgres"))
    )


@needs_postgres
async def test_a_login_that_existed_before_and_is_not_the_admins_to_administer_is_refused(
    cluster: Cluster,
) -> None:
    admin, login, database = cluster.name("qp_adm"), cluster.name(), cluster.name()
    await cluster.run(f"CREATE ROLE \"{admin}\" LOGIN CREATEDB CREATEROLE PASSWORD 'adm-pw'")
    await cluster.run(f"CREATE ROLE \"{login}\" LOGIN PASSWORD 'pw-1'")  # made by the superuser
    settings = cluster.settings(
        login, "pw-1", database, admin=cluster.target(admin, "adm-pw", "postgres")
    )
    with pytest.raises(DbInitError, match="ADMIN OPTION"):
        await provision(settings)
    assert await cluster.count(login, database) == (1, 0)  # nothing was half made


@needs_postgres
async def test_the_server_starts_on_a_database_that_did_not_exist(cluster: Cluster) -> None:
    login, database = cluster.name(), cluster.name()
    app = create_app(
        cluster.settings(
            login,
            AWKWARD,
            database,
            QAUTH_AUTO_MIGRATE="true",
            QAUTH_COOKIE_SECURE="false",
            QAUTH_BACKGROUND="false",
            QAUTH_UI="false",
        )
    )
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as client,
    ):
        assert (await client.get("/auth/health")).json() == {"status": "ok"}
        assert (await client.get("/auth/ready")).status_code == 200
    assert await cluster.owner(database) == login


async def test_an_admin_url_left_set_while_provisioning_is_off_is_warned_about(
    tmp_path,  # type: ignore[no-untyped-def]
    caplog,  # type: ignore[no-untyped-def]
) -> None:
    app = create_app(
        Settings.from_env(
            {
                "QAUTH_SECRET_KEY": "k" * 40,
                "QAUTH_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/x.db",
                "QAUTH_DB_ADMIN_URL": "postgresql+asyncpg://admin:s3cret@db:5432/postgres",
                "QAUTH_AUTO_MIGRATE": "true",
                "QAUTH_COOKIE_SECURE": "false",
                "QAUTH_BACKGROUND": "false",
                "QAUTH_UI": "false",
            }
        )
    )
    with caplog.at_level(logging.WARNING, logger="qauth.dbinit"):
        async with app.router.lifespan_context(app):
            pass
    assert "QAUTH_DB_ADMIN_URL is set but QAUTH_DB_PROVISION is not true" in caplog.text
    assert "s3cret" not in caplog.text
