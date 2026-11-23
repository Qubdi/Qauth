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
        ids = select(key).where(*where).limit(batch)
        result = await session.execute(delete(model).where(key.in_(ids)))
        removed = int(result.rowcount or 0)  # type: ignore[attr-defined]
        await session.commit()
        total += removed
        if removed < batch:
            return total
