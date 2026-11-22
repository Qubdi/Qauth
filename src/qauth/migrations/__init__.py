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
from sqlalchemy import Connection
from sqlalchemy.ext.asyncio import AsyncEngine

_DIR = Path(__file__).parent


def _config(connection: Connection) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(_DIR))
    cfg.attributes["connection"] = connection
    return cfg


def upgrade(connection: Connection, revision: str = "head") -> None:
    """Bring the qauth tables to `revision` using an open synchronous connection."""
    command.upgrade(_config(connection), revision)


def downgrade(connection: Connection, revision: str) -> None:
    command.downgrade(_config(connection), revision)


async def migrate(engine: AsyncEngine, revision: str = "head") -> None:
    """Async entry point: create or upgrade the qauth tables."""
    async with engine.begin() as conn:
        await conn.run_sync(upgrade, revision)
