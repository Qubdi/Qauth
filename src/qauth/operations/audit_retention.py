# SPDX-License-Identifier: Apache-2.0
"""How long each pool's audit log is kept.

QAuth's own log follows `audit_retention_days`. A group or an app with its own people may choose how
long its log is kept, shorter (less personal data) or longer (a compliance need), between 30 days
and 10 years. The choice is the pool's own: it is saved with the pool and the housekeeping job
deletes each pool's rows by its own number.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError
from ..models import INSTANCE_REALM_ID, AuditLog, InstanceSetting

if TYPE_CHECKING:
    from ..app import Qauth

DAYS_RANGE = (30, 3650)
KEY = "audit_retention:"  # InstanceSetting key prefix, then the pool's id


class AuditRetention:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def custom(self, session: AsyncSession, realm_id: uuid.UUID) -> int | None:
        """The days a pool chose, or None when it follows the default."""
        row = await session.get(InstanceSetting, f"{KEY}{realm_id}")
        days = row.value.get("days") if row is not None and isinstance(row.value, dict) else None
        return days if isinstance(days, int) and not isinstance(days, bool) else None

    async def days(self, session: AsyncSession, realm_id: uuid.UUID) -> int:
        """How long a pool's log is kept now."""
        return await self.custom(session, realm_id) or self.q.config.audit_retention_days

    async def overrides(self, session: AsyncSession) -> dict[uuid.UUID, int]:
        out: dict[uuid.UUID, int] = {}
        rows = await session.execute(
            select(InstanceSetting).where(InstanceSetting.key.like(f"{KEY}%"))
        )
        for row in rows.scalars():
            days = row.value.get("days") if isinstance(row.value, dict) else None
            if isinstance(days, int) and not isinstance(days, bool):
                try:
                    out[uuid.UUID(row.key.removeprefix(KEY))] = days
                except ValueError:
                    continue
        return out

    async def set(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        days: int | None,
        *,
        actor: Actor,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Choose how long a pool's log is kept (None: follow the default again)."""
        if realm_id == INSTANCE_REALM_ID:
            raise AuthError("invalid_retention", status=422)  # QAuth's own follows its settings
        if days is not None and not (
            isinstance(days, int)
            and not isinstance(days, bool)
            and DAYS_RANGE[0] <= days <= DAYS_RANGE[1]
        ):
            raise AuthError("invalid_retention", status=422)
        key = f"{KEY}{realm_id}"
        row = await session.get(InstanceSetting, key)
        if days is None:
            if row is not None:
                await session.delete(row)
        elif row is None:
            session.add(InstanceSetting(key=key, value={"days": days}))
        else:
            row.value = {"days": days}
        self.q.audit.write(
            session,
            Events.AUDIT_RETENTION,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            details={"days": days},
        )
        await session.commit()

    async def purge(self, session: AsyncSession, default_days: int | None = None) -> int:
        """Delete what has outlived its pool's retention. Pools that chose their own number use it;
        the rest (QAuth's own among them) use `default_days`."""
        default = default_days if default_days is not None else self.q.config.audit_retention_days
        now = self.q.clock()
        overrides = await self.overrides(session)
        audit = self.q.audit
        removed = await audit.purge_where(
            session,
            AuditLog.realm_id.not_in(list(overrides)) if overrides else AuditLog.id.is_not(None),
            AuditLog.occurred_at < now - timedelta(days=default),
        )
        for realm_id, days in overrides.items():
            removed += await audit.purge_where(
                session,
                AuditLog.realm_id == realm_id,
                AuditLog.occurred_at < now - timedelta(days=days),
            )
        return removed

