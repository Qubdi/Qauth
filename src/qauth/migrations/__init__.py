# SPDX-License-Identifier: Apache-2.0
"""Schema migrations shipped with qauth.

qauth keeps its own Alembic history in the table `qauth_alembic_version`, so it never mixes
with a product's own migrations. Products call `await migrate(engine)` at deploy time, or run
`upgrade(connection)` from inside their own migration flow.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

_DIR = Path(__file__).parent

# "qauth" as a number: every process that migrates takes this lock first
_LOCK_KEY = 0x7161757468
# DDL waits at most this long for a table lock: a migration queued behind a long query would
# otherwise block every request that follows it on that table (DB-065)
LOCK_TIMEOUT = "15s"
LOCK_ATTEMPTS = 4
_LOCK_NOT_AVAILABLE = "55P03"


def _config(connection: Connection) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(_DIR))
    cfg.attributes["connection"] = connection
    return cfg


def upgrade(
    connection: Connection, revision: str = "head", *, lock_timeout: str | None = None
) -> None:
    """Bring the qauth tables to `revision` using an open synchronous connection.

    On Postgres a transaction-level advisory lock makes replicas that start together take turns:
    the second one waits, then finds nothing left to do. The lock ends with the transaction."""
    if connection.dialect.name == "postgresql":
        connection.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK_KEY})
        # after the advisory lock, so waiting for another replica's migration is not cut short
        if lock_timeout:  # only for callers that own the transaction (`migrate`)
            connection.execute(text(f"SET LOCAL lock_timeout = '{lock_timeout}'"))
    command.upgrade(_config(connection), revision)


def downgrade(connection: Connection, revision: str) -> None:
    command.downgrade(_config(connection), revision)


def _lock_timed_out(exc: BaseException) -> bool:
    orig = getattr(exc, "orig", None)
    return (getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)) == _LOCK_NOT_AVAILABLE


async def migrate(engine: AsyncEngine, revision: str = "head") -> None:
    """Async entry point: create or upgrade the qauth tables. A migration that could not get a
    table lock in time is rolled back whole and tried again, a few times, so a long query on a
    busy table delays it instead of stalling that table's traffic."""
    for attempt in range(1, LOCK_ATTEMPTS + 1):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(upgrade, revision, lock_timeout=LOCK_TIMEOUT)
            return
        except DBAPIError as exc:
            if attempt == LOCK_ATTEMPTS or not _lock_timed_out(exc):
                raise
            await asyncio.sleep(2.0 * attempt)
