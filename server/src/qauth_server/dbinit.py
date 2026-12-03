# SPDX-License-Identifier: Apache-2.0
"""Database provisioning: the login and the database QAuth runs as, made at start when they are missing.

With `QAUTH_DB_PROVISION=true` the server connects once with `QAUTH_DB_ADMIN_URL` (a privileged login) and makes what
`QAUTH_DATABASE_URL` names: the login, with its password, and the database it owns. It does the job of the one-shot
container a Compose file would otherwise need for a PostgreSQL that is shared with another product (docs/SERVER.md,
"Database provisioning"). It never drops anything and never changes a database that exists; a login that exists keeps
everything but its password. Off (the default) this module does nothing."""

from __future__ import annotations

import asyncio
import logging
import re

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine
from sqlalchemy.pool import NullPool

from .settings import Settings, provision_target

log = logging.getLogger("qauth.dbinit")

# one lock for every copy that starts at once (the copies take turns instead of racing); it is held by the admin
# connection and goes with it when it closes. "QAUTHDB1" in ASCII, which fits a bigint
LOCK_KEY = 0x5141555448444231
DUPLICATE_OBJECT = "42710"  # a login of that name was made in the meantime
DUPLICATE_DATABASE = "42P04"  # a database of that name was made in the meantime
OBJECT_IN_USE = "55006"  # template1 is being copied by someone else: try again
INSUFFICIENT_PRIVILEGE = "42501"
PRIVILEGE_HINT = (
    " (the login in QAUTH_DB_ADMIN_URL must be a superuser, or have CREATEDB and CREATEROLE and "
    "ADMIN OPTION on the login that is made, which it has when it made that login itself)"
)


class DbInitError(RuntimeError):
    """Provisioning failed. The message says why; it never carries the password or a statement."""

    def __init__(self, message: str, sqlstate: str | None = None) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate


def _why(exc: BaseException) -> str:
    """The reason a call failed, from the driver's own message: not the statement and not its values, because
    a CREATE ROLE carries the password and SQLAlchemy's message for an error quotes the statement."""
    inner = getattr(exc, "orig", None) or exc
    first = (str(inner).strip().splitlines() or [""])[0]
    first = re.sub(r"^<class '[^']*'>:\s*", "", first)
    return first or type(inner).__name__


def _sqlstate(exc: DBAPIError) -> str | None:
    inner = getattr(exc, "orig", None)
    return getattr(inner, "sqlstate", None) or getattr(inner, "pgcode", None)


def wanted(settings: Settings) -> bool:
    return settings.db_provision


async def provision(settings: Settings) -> None:
    """Make the login and the database `QAUTH_DATABASE_URL` names, if they are missing. Raises DbInitError (the
    start stops with the reason) when the admin connection fails or lacks the right to make them."""
    assert settings.db_admin_url
    login, password, database = provision_target(settings.database_url)
    admin = make_url(settings.db_admin_url)
    if not admin.database:
        admin = admin.set(database="postgres")  # DDL for another database can be sent from any one
    engine = create_async_engine(
        admin,
        poolclass=NullPool,  # one connection, closed at the end: the admin login is not kept open
        hide_parameters=True,
        isolation_level="AUTOCOMMIT",  # CREATE DATABASE cannot run inside a transaction
        connect_args={"timeout": settings.db_connect_timeout},
    )
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT pg_advisory_lock(cast(:k as bigint))"), {"k": LOCK_KEY})
            await _make(conn, admin.username, login, password, database)
    except DbInitError:
        raise
    except (DBAPIError, OSError) as exc:
        raise DbInitError(f"QAUTH_DB_ADMIN_URL: {_why(exc)}") from None
    finally:
        await engine.dispose()


async def _make(
    conn: AsyncConnection, admin: str | None, login: str, password: str, database: str
) -> None:
    role = (
        await conn.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = :n"), {"n": login})
    ).first()
    if role is None:
        try:
            await _ddl(
                conn, "CREATE ROLE %I LOGIN PASSWORD %L", login, password, what=f"the login {login}"
            )
            log.info("made the database login %s", login)
        except DbInitError as exc:
            if exc.sqlstate != DUPLICATE_OBJECT:
                raise
            log.info("the database login %s was made by another copy; nothing more to do", login)
    elif login == admin:
        log.info("the login %s is also the admin login: its password is left as it is", login)
    elif role.rolsuper:
        log.warning(
            "the database login %s exists and is a superuser: its password is left as it is "
            "(QAuth should not run as a superuser; give it a login of its own)",
            login,
        )
    else:
        try:  # a login that exists gets the password the settings name, so the .env stays the one place it is kept
            await _ddl(
                conn, "ALTER ROLE %I PASSWORD %L", login, password, what=f"the password of {login}"
            )
        except DbInitError as exc:
            log.warning(
                "could not set the password of the database login %s (%s); if it is not the one in "
                "QAUTH_DATABASE_URL already, QAuth will not be able to sign in to the database",
                login,
                exc,
            )
    owner = (
        await conn.execute(
            text(
                "SELECT r.rolname FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba "
                "WHERE d.datname = :d"
            ),
            {"d": database},
        )
    ).scalar_one_or_none()
    if owner is None:
        superuser = (
            await conn.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user"))
        ).scalar_one()
        await _create_database(conn, database, login, grant=not superuser and login != admin)
    elif owner != login:
        log.warning(
            "the database %s exists and belongs to %s, not to %s: left as it is",
            database,
            owner,
            login,
        )
    else:
        log.info("the database %s already exists", database)


async def _create_database(
    conn: AsyncConnection, database: str, login: str, *, grant: bool
) -> None:
    if grant:
        # a login that is not a superuser can only make a database for a role it may become, so it is given that right
        # for as long as the statement takes (it holds ADMIN OPTION on a login it made itself) and it is taken back after
        await _ddl(
            conn,
            "GRANT %I TO CURRENT_USER",
            login,
            what=f"the right to make a database for {login}",
        )
    try:
        for attempt in range(1, 6):
            try:
                await _ddl(
                    conn,
                    "CREATE DATABASE %I OWNER %I",
                    database,
                    login,
                    what=f"the database {database}",
                )
            except DbInitError as exc:
                if exc.sqlstate == DUPLICATE_DATABASE:
                    log.info(
                        "the database %s was made by another copy; nothing more to do", database
                    )
                    return
                if exc.sqlstate == OBJECT_IN_USE and attempt < 5:  # someone is copying template1
                    await asyncio.sleep(attempt)
                    continue
                raise
            log.info("made the database %s, owned by %s", database, login)
            return
    finally:
        if grant:
            try:
                await _ddl(
                    conn,
                    "REVOKE %I FROM CURRENT_USER",
                    login,
                    what=f"the taking back of the right to become {login}",
                )
            except DbInitError as exc:
                log.warning("%s", exc)


async def _ddl(conn: AsyncConnection, template: str, *values: str, what: str) -> None:
    """Run a statement whose names and password are put in by the server (`format` with %I and %L), so no value
    is ever pasted into SQL here. A failure says what could not be made and why, and nothing else."""
    marks = ", ".join(f"cast(:v{i} as text)" for i in range(len(values)))
    params = {f"v{i}": value for i, value in enumerate(values)}
    try:
        statement = (
            await conn.execute(
                text(f"SELECT format(cast(:t as text), {marks})"), {"t": template, **params}
            )
        ).scalar_one()
        await conn.exec_driver_sql(statement)
    except DBAPIError as exc:
        state = _sqlstate(exc)
        hint = PRIVILEGE_HINT if state == INSUFFICIENT_PRIVILEGE else ""
        raise DbInitError(f"making {what} failed: {_why(exc)}{hint}", state) from None
