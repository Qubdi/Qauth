# SPDX-License-Identifier: Apache-2.0
"""The housekeeping job: what `qauth maintenance` and the server's background loop both run."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import delete, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from .batching import BATCH, delete_batched
from .models import KnownAddress, RefreshToken
from .stores.db import DbEphemeralStore, DbThrottleStore

if TYPE_CHECKING:
    from .app import Qauth


async def _purge_known_addresses(session: AsyncSession, cutoff: datetime) -> int:
    total = 0
    while True:
        keys = (
            select(KnownAddress.user_id, KnownAddress.ip_hash)
            .where(KnownAddress.last_success < cutoff)
            .limit(BATCH)
        )
        result = await session.execute(
            delete(KnownAddress).where(
                tuple_(KnownAddress.user_id, KnownAddress.ip_hash).in_(keys)
            )
        )
        removed = int(result.rowcount or 0)  # type: ignore[attr-defined]
        await session.commit()
        total += removed
        if removed < BATCH:
            return total


async def run_maintenance(q: Qauth, session: AsyncSession) -> dict[str, int]:
    """Remove what has outlived its purpose. Never touches accounts. Safe to run often, and from
    several instances at once."""
    cfg, now = q.config, q.clock()
    removed = {
        "audit_rows": await q.audit.purge(session, cfg.audit_retention_days),
        "expired_marks": await DbEphemeralStore().purge(session, now),
    }
    removed["expired_refresh_tokens"] = await delete_batched(
        session, RefreshToken, RefreshToken.id, RefreshToken.expires_at <= now
    )
    # the longest window in use is the hourly password-reset counter
    idle = max(cfg.login_window, cfg.lockout_seconds, 3600) * 2
    removed["idle_throttle_counters"] = await DbThrottleStore().purge(session, now, idle)
    # KnownAddress has a two-column key, so it is deleted by the one the batch helper can use
    removed["stale_known_addresses"] = await _purge_known_addresses(
        session, now - timedelta(days=cfg.known_address_days)
    )
    removed["sent_messages"] = await q.email.purge(session)
    await session.commit()
    return removed
