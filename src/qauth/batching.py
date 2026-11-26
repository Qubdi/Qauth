# SPDX-License-Identifier: Apache-2.0
"""Bounded deletes: housekeeping removes old rows a slice at a time, so one run never holds a
huge transaction (long locks, a burst of write-ahead log, a stalled replica)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

BATCH = 5000


async def delete_batched(
    session: AsyncSession, model: Any, key: Any, *where: Any, batch: int = BATCH
) -> int:
    """Delete the rows of `model` matching `where`, `batch` at a time (`key` is a single-column
    primary key). Commits after each slice and returns the number removed."""
    total = 0
    while True:
        # oldest key first, and rows another copy is already deleting are skipped, so replicas
        # running housekeeping together take different slices instead of waiting on each other
        ids = select(key).where(*where).order_by(key).limit(batch).with_for_update(skip_locked=True)
        result = await session.execute(delete(model).where(key.in_(ids)))
        removed = int(result.rowcount or 0)  # type: ignore[attr-defined]
        await session.commit()
        total += removed
        if removed < batch:
            return total


async def release_connection(session: AsyncSession) -> None:
    """End the session's read-only transaction before a slow network call, so the pooled connection
    goes back to the pool instead of idling for the length of the call (DB-062, DB-063).

    Needs `expire_on_commit=False` (qauth requires it), so the rows already loaded stay usable.
    A session with unflushed work is left alone: committing it here would commit what the caller
    meant to commit later, or not at all."""
    if session.new or session.dirty or session.deleted:
        return
    await session.commit()
