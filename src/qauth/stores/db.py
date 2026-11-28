# SPDX-License-Identifier: Apache-2.0
"""Postgres-backed stores: the default. They run in the caller's session, so the caller's commit
makes the write durable. Rows are locked while updated, so concurrent requests cannot lose counts."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy import delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..batching import delete_batched
from ..models import EphemeralKey, ThrottleCounter
from ..upsert import insert_if_absent
from .base import (
    CachedSession,
    FailResult,
    ThrottleState,
    apply_fail,
    apply_hit,
    claim_until,
    locked_until,
)


def _state(row: ThrottleCounter | None) -> ThrottleState | None:
    return None if row is None else ThrottleState(row.count, row.window_start, row.locked_until)


class DbThrottleStore:
    async def _locked_row(
        self, session: AsyncSession, key: str, now: datetime
    ) -> ThrottleCounter | None:
        stmt = select(ThrottleCounter).where(ThrottleCounter.key == key).with_for_update()
        return (await session.execute(stmt)).scalar_one_or_none()

    async def _write(
        self, session: AsyncSession, key: str, row: ThrottleCounter | None, new: ThrottleState
    ) -> None:
        if row is not None:
            row.count, row.window_start, row.locked_until = (
                new.count,
                new.window_start,
                new.locked_until,
            )
            await session.flush()
            return
        # one INSERT ... ON CONFLICT DO NOTHING, no savepoint (DB-070)
        if not await insert_if_absent(
            session,
            ThrottleCounter,
            key=key,
            count=new.count,
            window_start=new.window_start,
            locked_until=new.locked_until,
        ):
            # another request created the row first: lock it and apply our change on top
            raise _Retry

    async def _update(
        self, session: AsyncSession, key: str, now: datetime, compute
    ) -> ThrottleState:  # type: ignore[no-untyped-def]
        for _ in range(3):
            row = await self._locked_row(session, key, now)
            new = compute(_state(row))
            try:
                await self._write(session, key, row, new)
                return new
            except _Retry:
                continue
        raise RuntimeError("throttle counter update kept conflicting")

    async def check(self, session: AsyncSession, key: str, now: datetime) -> datetime | None:
        row = (
            await session.execute(select(ThrottleCounter).where(ThrottleCounter.key == key))
        ).scalar_one_or_none()
        return locked_until(_state(row), now)

    async def fail(
        self,
        session: AsyncSession,
        key: str,
        *,
        limit: int,
        window: int,
        lockout: int,
        now: datetime,
    ) -> FailResult:
        new = await self._update(
            session,
            key,
            now,
            lambda s: apply_fail(s, limit=limit, window=window, lockout=lockout, now=now),
        )
        return FailResult(new.count, new.locked_until)

    async def hit(self, session: AsyncSession, key: str, *, window: int, now: datetime) -> int:
        new = await self._update(session, key, now, lambda s: apply_hit(s, window=window, now=now))
        return new.count

    async def reset(self, session: AsyncSession, key: str) -> None:
        await session.execute(delete(ThrottleCounter).where(ThrottleCounter.key == key))

    async def purge(self, session: AsyncSession, now: datetime, idle_seconds: int) -> int:
        """Housekeeping: drop counters that are neither locked nor touched for `idle_seconds`.
        Without this, random emails or addresses would grow the table without bound."""
        return await delete_batched(
            session,
            ThrottleCounter,
            ThrottleCounter.key,
            ThrottleCounter.window_start < now - timedelta(seconds=idle_seconds),
            or_(ThrottleCounter.locked_until.is_(None), ThrottleCounter.locked_until <= now),
        )


class _Retry(Exception):
    pass


class DbEphemeralStore:
    async def release(self, session: AsyncSession, key: str) -> None:
        """Give a claim back (SRV-054: the work it guarded did not happen)."""
        await session.execute(delete(EphemeralKey).where(EphemeralKey.key == key))

    async def claim(self, session: AsyncSession, key: str, *, ttl: int, now: datetime) -> bool:
        # SRV-365: the common case (a claim still held) is decided from an unlocked read, so
        # requests on one session do not queue on the row lock until their transaction ends
        current = (
            await session.execute(select(EphemeralKey.expires_at).where(EphemeralKey.key == key))
        ).scalar_one_or_none()
        if claim_until(current, ttl=ttl, now=now) is None:
            return False
        for _ in range(3):
            row = (
                await session.execute(
                    select(EphemeralKey)
                    .where(EphemeralKey.key == key)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            new = claim_until(None if row is None else row.expires_at, ttl=ttl, now=now)
            if new is None:
                return False
            if row is not None:
                row.expires_at = new
                await session.flush()
                return True
            if await insert_if_absent(session, EphemeralKey, key=key, expires_at=new):
                return True
            # lost the race to create it; look again
        return False

    async def purge(self, session: AsyncSession, now: datetime) -> int:
        """Housekeeping: drop expired claims (called from the maintenance job)."""
        return await delete_batched(
            session, EphemeralKey, EphemeralKey.key, EphemeralKey.expires_at <= now
        )


class NullRevocationCache:
    """No cache: every request reads the session row. This is strict, and the default."""

    async def get(self, sid: uuid.UUID) -> CachedSession | None:
        return None

    async def put(self, sid: uuid.UUID, value: CachedSession, ttl: int) -> None:
        return None

    async def revoke(self, sids: list[uuid.UUID], ttl: int) -> None:
        return None
