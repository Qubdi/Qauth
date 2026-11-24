# SPDX-License-Identifier: Apache-2.0
"""Schema migrations shipped with qauth.

qauth keeps its own Alembic history in the table `qauth_alembic_version`, so it never mixes
with a product's own migrations. Products call `await migrate(engine)` at deploy time, or run
`upgrade(connection)` from inside their own migration flow.
"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, text
from sqlalchemy.ext.asyncio import AsyncEngine

_DIR = Path(__file__).parent

# "qauth" as a number: every process that migrates takes this lock first
_LOCK_KEY = 0x7161757468


def _config(connection: Connection) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(_DIR))
    cfg.attributes["connection"] = connection
    return cfg


def upgrade(connection: Connection, revision: str = "head") -> None:
    """Bring the qauth tables to `revision` using an open synchronous connection.

    On Postgres a transaction-level advisory lock makes replicas that start together take turns:
    the second one waits, then finds nothing left to do. The lock ends with the transaction."""
    if connection.dialect.name == "postgresql":
        connection.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK_KEY})
    command.upgrade(_config(connection), revision)


def downgrade(connection: Connection, revision: str) -> None:
    command.downgrade(_config(connection), revision)


async def migrate(engine: AsyncEngine, revision: str = "head") -> None:
    """Async entry point: create or upgrade the qauth tables."""
    async with engine.begin() as conn:
        await conn.run_sync(upgrade, revision)
