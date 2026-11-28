# SPDX-License-Identifier: Apache-2.0
"""Schema migrations shipped with qauth.

qauth keeps its own Alembic history in the table `qauth_alembic_version`, so it never mixes
with a product's own migrations. Products call `await migrate(engine)` at deploy time, or run
`upgrade(connection)` from inside their own migration flow.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

log = logging.getLogger("qauth.migrations")
_DIR = Path(__file__).parent

# "qauth" as a number: every process that migrates takes this lock first
_LOCK_KEY = 0x7161757468
# DDL waits at most this long for a table lock: a migration queued behind a long query would
# otherwise block every request that follows it on that table (DB-065)
LOCK_TIMEOUT = "15s"
LOCK_ATTEMPTS = 4
_LOCK_NOT_AVAILABLE = "55P03"


def head_revision() -> str:
    """The newest revision this version of qauth knows."""
    from alembic.script import ScriptDirectory

    cfg = Config()
    cfg.set_main_option("script_location", str(_DIR))
    return ScriptDirectory.from_config(cfg).get_current_head() or ""


def _known_revisions() -> set[str]:
    from alembic.script import ScriptDirectory

    cfg = Config()
    cfg.set_main_option("script_location", str(_DIR))
    return {r.revision for r in ScriptDirectory.from_config(cfg).walk_revisions()}


async def schema_state(session) -> str:  # type: ignore[no-untyped-def]
    """`missing` (no version table or no row), `behind` (a revision this version knows, not the
    newest), `current` or `ahead` (a revision this version does not know: a newer copy migrated the
    database, as in a rolling update or a rollback; expand-then-contract keeps this copy working)."""
    try:
        found = (
            await session.execute(text("SELECT version_num FROM qauth_alembic_version"))
        ).scalar_one_or_none()
    except DBAPIError:
        await session.rollback()
        return "missing"
    if found is None:
        return "missing"
    if found == head_revision():
        return "current"
    return "behind" if found in _known_revisions() else "ahead"


async def schema_current(session) -> bool:  # type: ignore[no-untyped-def]
    """OPS-008, SRV-364: whether the database is at this version's newest revision or ahead of it
    (False when the table is missing or behind). For a server that does not migrate by itself."""
    return await schema_state(session) in ("current", "ahead")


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
            # DB-027: a migration (index builds, backfills) may outlast the server's per-statement limit
            connection.execute(text("SET LOCAL statement_timeout = 0"))
            connection.execute(text("SET LOCAL idle_in_transaction_session_timeout = 0"))
    command.upgrade(_config(connection), revision)


def downgrade(connection: Connection, revision: str, *, allow_data_loss: bool = False) -> None:
    """Take the qauth tables back to `revision`. A migration that deleted rows on the way up
    (0002 orphans, 0010 roles) cannot bring them back: going down through it is refused unless
    `allow_data_loss=True` (DB-051)."""
    cfg = _config(connection)
    cfg.attributes["allow_data_loss"] = allow_data_loss
    command.downgrade(cfg, revision)


def require_data_loss_ok(what: str) -> None:
    """Called by a migration's `downgrade` that cannot restore what its `upgrade` removed."""
    from alembic import op

    if not op.get_context().config.attributes.get("allow_data_loss"):  # type: ignore[union-attr]
        raise RuntimeError(
            f"downgrading would not restore {what}; pass allow_data_loss=True to downgrade() "
            "if that is acceptable (restore from a backup instead if it is not)"
        )


def _lock_timed_out(exc: BaseException) -> bool:
    orig = getattr(exc, "orig", None)
    return (getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)) == _LOCK_NOT_AVAILABLE


# constraints that are added NOT VALID by a migration and validated outside its transaction (DB-048)
VALIDATE_AFTER = (
    ("qauth_oidc_grants", "fk_qauth_oidc_grants_client_id"),
    ("qauth_project_members", "fk_qauth_project_members_client_id"),
    ("qauth_project_mfa", "fk_qauth_project_mfa_client_id"),
    ("qauth_invitation_redemptions", "fk_qauth_redemptions_user_id"),
    ("qauth_invitation_redemptions", "fk_qauth_redemptions_invitation_id"),
)


def validate_constraints(connection: Connection) -> list[str]:
    """Validate the foreign keys that migration 0002 left NOT VALID (Postgres). Take a connection
    in autocommit mode (or any outside a transaction you hold locks in): VALIDATE only needs a
    lock that lets reads and writes continue, but it should not extend a long transaction.
    A constraint that fails (rows broke it meanwhile) is left as it was and named in the result."""
    if connection.dialect.name != "postgresql":
        return []
    failed: list[str] = []
    for table, name in VALIDATE_AFTER:
        pending = connection.execute(
            text(
                "SELECT 1 FROM pg_constraint WHERE conname = :n AND NOT convalidated "
                "AND conrelid = to_regclass(:t)"
            ),
            {"n": name, "t": table},
        ).first()
        if pending is None:
            continue
        try:
            connection.execute(text(f"ALTER TABLE {table} VALIDATE CONSTRAINT {name}"))
        except DBAPIError:
            failed.append(name)
    return failed


async def migrate(engine: AsyncEngine, revision: str = "head") -> None:
    """Async entry point: create or upgrade the qauth tables. A migration that could not get a
    table lock in time is rolled back whole and tried again, a few times, so a long query on a
    busy table delays it instead of stalling that table's traffic."""
    for attempt in range(1, LOCK_ATTEMPTS + 1):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(upgrade, revision, lock_timeout=LOCK_TIMEOUT)
            break
        except DBAPIError as exc:
            if attempt == LOCK_ATTEMPTS or not _lock_timed_out(exc):
                raise
            await asyncio.sleep(2.0 * attempt)
    if engine.dialect.name == "postgresql":  # DB-048: after the commit, one constraint at a time
        async with engine.connect() as conn:
            conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            failed = await conn.run_sync(validate_constraints)
        if failed:
            log.warning(
                "could not validate constraints %s: rows break them; fix and re-run", failed
            )
