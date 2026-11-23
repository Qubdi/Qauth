# SPDX-License-Identifier: Apache-2.0
"""The housekeeping job: what `qauth maintenance` and the server's background loop both run."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from .models import KnownAddress, RefreshToken
from .stores.db import DbEphemeralStore, DbThrottleStore

if TYPE_CHECKING:
    from .app import Qauth


async def run_maintenance(q: Qauth, session: AsyncSession) -> dict[str, int]:
    """Remove what has outlived its purpose. Never touches accounts. Safe to run often, and from
    several instances at once."""
    cfg, now = q.config, q.clock()
    removed = {
        "audit_rows": await q.audit.purge(session, cfg.audit_retention_days),
        "expired_marks": await DbEphemeralStore().purge(session, now),
    }
    tokens = await session.execute(delete(RefreshToken).where(RefreshToken.expires_at <= now))
    removed["expired_refresh_tokens"] = int(tokens.rowcount or 0)  # type: ignore[attr-defined]
    # the longest window in use is the hourly password-reset counter
    idle = max(cfg.login_window, cfg.lockout_seconds, 3600) * 2
    removed["idle_throttle_counters"] = await DbThrottleStore().purge(session, now, idle)
    known = await session.execute(
        delete(KnownAddress).where(
            KnownAddress.last_success < now - timedelta(days=cfg.known_address_days)
        )
    )
    removed["stale_known_addresses"] = int(known.rowcount or 0)  # type: ignore[attr-defined]
    removed["sent_messages"] = await q.email.purge(session)
    await session.commit()
    return removed
