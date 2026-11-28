# SPDX-License-Identifier: Apache-2.0
"""Monthly partitions of the audit log (DB-073, Postgres only; SQLite has one plain table).

Migration 0024 turns `qauth_audit_log` into a table partitioned by month. This keeps it that way: the
maintenance job adds the coming months, and drops a month once everything in it is older than the
longest retention in use (the row purge has emptied it by then, so the drop is instant).

Making and dropping partitions needs the role that owns the table. A deployment that runs the server on
a limited role (docs/SERVER.md "Database roles") runs `qauth maintenance` as the owner now and then, or
relies on the default partition, which accepts any row; the months are then made, with their rows moved
in, by the next owner run.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

if TYPE_CHECKING:
    from ..app import Qauth

log = logging.getLogger(__name__)
TABLE = "qauth_audit_log"
LOCK_TIMEOUT = "3s"
_LOCK_NOT_AVAILABLE = "55P03"
MONTHS_AHEAD = 3
_NAME = re.compile(rf"^{TABLE}_p(\d{{4}})(\d{{2}})$")


def _month(year: int, month: int) -> datetime:
    return datetime(year, month, 1, tzinfo=UTC)


def _next(start: datetime) -> datetime:
    return _month(start.year + (start.month == 12), start.month % 12 + 1)


def _literal(moment: datetime) -> str:
    return (
        f"'{moment.strftime('%Y-%m-%d')} 00:00:00+00'"  # built here from a date, never from input
    )


class AuditPartitions:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    @staticmethod
    def _postgres(session: AsyncSession) -> bool:
        return session.get_bind().dialect.name == "postgresql"

    async def existing(self, session: AsyncSession) -> dict[datetime, str]:
        """Month start -> partition name, for the monthly partitions that exist."""
        rows = await session.execute(
            text(
                "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
                "JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = :t "
                "AND p.relnamespace = current_schema()::regnamespace"
            ),
            {"t": TABLE},
        )
        found: dict[datetime, str] = {}
        for (name,) in rows:
            m = _NAME.match(name)
            if m:
                found[_month(int(m.group(1)), int(m.group(2)))] = name
        return found

    async def ensure(self, session: AsyncSession, months_ahead: int = MONTHS_AHEAD) -> int:
        """Make the partitions of this month and the next `months_ahead`; returns how many were made."""
        if not self._postgres(session):
            return 0
        have = await self.existing(session)
        if not have:
            return 0  # not partitioned (migration 0024 has not run)
        now = self.q.clock().astimezone(UTC)
        start = _month(now.year, now.month)
        made = 0
        for _ in range(months_ahead + 1):
            end = _next(start)
            if start not in have:
                await self._create(session, start, end)
                made += 1
            start = end
        return made

    async def _create(self, session: AsyncSession, start: datetime, end: datetime) -> None:
        await self._lock_timeout(session)
        name = f"{TABLE}_p{start:%Y%m}"
        bounds = f"FOR VALUES FROM ({_literal(start)}) TO ({_literal(end)})"
        try:
            async with session.begin_nested():
                await session.execute(text(f"CREATE TABLE {name} PARTITION OF {TABLE} {bounds}"))
        except DBAPIError as exc:
            if (
                getattr(exc.orig, "sqlstate", "") != "23514"
            ):  # the default partition holds rows of this month
                raise
            # move them: build the partition on its own, fill it from the default one, then attach it
            async with session.begin_nested():
                await session.execute(
                    text(
                        f"CREATE TABLE {name} (LIKE {TABLE} INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"
                    )
                )
                await session.execute(
                    text(
                        f"WITH moved AS (DELETE FROM {TABLE}_default WHERE occurred_at >= {_literal(start)} "
                        f"AND occurred_at < {_literal(end)} RETURNING *) INSERT INTO {name} SELECT * FROM moved"
                    )
                )
                await session.execute(text(f"ALTER TABLE {TABLE} ATTACH PARTITION {name} {bounds}"))

    async def drop_before(self, session: AsyncSession, cutoff: datetime) -> int:
        """Drop the monthly partitions that end at or before `cutoff`; returns how many."""
        if not self._postgres(session):
            return 0
        dropped = 0
        for start, name in sorted((await self.existing(session)).items()):
            if _next(start) <= cutoff.astimezone(UTC):
                await self._lock_timeout(session)
                await session.execute(text(f"DROP TABLE {name}"))
                dropped += 1
        return dropped

    @staticmethod
    async def _lock_timeout(session: AsyncSession) -> None:
        """DB-323: partition DDL needs a strong lock on the parent; a reader holding the table would
        queue it, and every audit insert behind it. Give up quickly instead (retried next run)."""
        await session.execute(text(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'"))

    async def maintain(self, session: AsyncSession) -> dict[str, int]:
        """What `qauth maintenance` runs: coming months, then months past every pool's retention."""
        if not self._postgres(session):
            return {}
        try:
            made = await self.ensure(session)
            longest = max(
                [
                    self.q.config.audit_retention_days,
                    *(await self.q.audit_retention.overrides(session)).values(),
                ]
            )
            dropped = await self.drop_before(session, self.q.clock() - timedelta(days=longest))
            await session.commit()
        except DBAPIError as exc:
            await session.rollback()
            state = getattr(exc.orig, "sqlstate", "")
            if (
                state == _LOCK_NOT_AVAILABLE
            ):  # DB-323: a reader holds the table; next run tries again
                log.warning(
                    "audit partitions: the table is busy, partition changes wait for the next run"
                )
                return {}
            if state != "42501":  # insufficient privilege: not the owner
                raise
            log.warning(
                "audit partitions: this database role does not own the table, so months were not made or "
                "dropped; run `qauth maintenance` as the table owner now and then (docs/SERVER.md)"
            )
            return {}
        return {"audit_partitions_made": made, "audit_partitions_dropped": dropped}
