# SPDX-License-Identifier: Apache-2.0
"""Signing-key rotation for each pool of people: by hand from the admin pages, or on a schedule.

A pool's schedule ("rotate every N days", or none) is kept in the instance settings. The
maintenance job rotates a pool whose active key has reached that age, and retires a key some time
after a newer one replaced it, once no token signed with it can still be valid."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from itertools import pairwise
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError
from ..models import InstanceSetting, SigningKey

if TYPE_CHECKING:
    from ..app import Qauth

DAYS_RANGE = (7, 730)
MIN_GRACE = 86400  # an old key stays published at least this long after it stops signing


def _setting(realm_id: uuid.UUID) -> str:
    return f"key_rotation:{realm_id}"


class KeyRotation:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def schedule(self, session: AsyncSession, realm_id: uuid.UUID) -> int | None:
        """Days between automatic rotations of a pool's key, or None when it is rotated by hand."""
        row = await session.get(InstanceSetting, _setting(realm_id))
        days = row.value.get("days") if row is not None and isinstance(row.value, dict) else None
        return days if isinstance(days, int) and not isinstance(days, bool) else None

    async def set_schedule(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        days: int | None,
        *,
        actor: Actor,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        if days is not None and not (
            isinstance(days, int)
            and not isinstance(days, bool)
            and DAYS_RANGE[0] <= days <= DAYS_RANGE[1]
        ):
            raise AuthError("invalid_rotation_days", status=422)
        row = await session.get(InstanceSetting, _setting(realm_id))
        if row is None:
            session.add(InstanceSetting(key=_setting(realm_id), value={"days": days}))
        else:
            row.value = {"days": days}
        self.q.audit.write(
            session,
            Events.KEY_SCHEDULE,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            details={"days": days},
        )
        await session.commit()

    async def status(self, session: AsyncSession, realm_id: uuid.UUID) -> dict[str, Any]:
        """The keys a pool publishes, newest first, its schedule and when the next rotation is due."""
        await self.q.keys.ring(
            session, realm_id
        )  # a pool that never signed anything gets its first key
        rows = await self._live(session, realm_id)
        days = await self.schedule(session, realm_id)
        active = next((r for r in rows if r.active), None)
        due = active.created_at + timedelta(days=days) if active is not None and days else None
        return {
            "rotate_every_days": days,
            "next_rotation": due,
            "grace_seconds": self._grace(),
            "keys": [{"kid": r.kid, "active": r.active, "created_at": r.created_at} for r in rows],
        }

    async def rotate(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        automatic: bool = False,
    ) -> str:
        kid = await self.q.keys.rotate(session, realm_id)
        self.q.audit.write(
            session,
            Events.KEY_ROTATED,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            details={"kid": kid, "automatic": automatic},
        )
        await session.commit()
        return kid

    async def run_due(self, session: AsyncSession) -> dict[str, int]:
        """Rotate every pool whose key has outlived its schedule, then retire superseded keys that
        have been out of use for the grace period. Safe to run often and from several replicas."""
        now = self.q.clock()
        rotated = retired = 0
        for realm_id in await self.q.keys.realms_with_keys(session):
            days = await self.schedule(session, realm_id)
            rows = await self._live(session, realm_id)
            active = next((r for r in rows if r.active), None)
            if days and active is not None and active.created_at + timedelta(days=days) <= now:
                # SRV-048: lock the active row and re-check that it is still active, so two
                # replicas that both saw it due do not both rotate (the second finds it replaced)
                still = (
                    await session.execute(
                        select(SigningKey.kid)
                        .where(SigningKey.kid == active.kid, SigningKey.active.is_(True))
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    )
                ).first()
                if still is None:
                    await session.rollback()
                    continue
                await self.rotate(session, realm_id, automatic=True)
                rotated += 1
                rows = await self._live(session, realm_id)
            retired += await self._retire_superseded(session, realm_id, rows, now)
        return {"keys_rotated": rotated, "keys_retired": retired}

    async def _retire_superseded(
        self, session: AsyncSession, realm_id: uuid.UUID, rows: list[SigningKey], now: datetime
    ) -> int:
        """A key stopped signing when the next one was made. Retire it once the grace is over."""
        grace = timedelta(seconds=self._grace())
        newest_first = sorted(rows, key=lambda r: r.created_at, reverse=True)
        gone = 0
        for newer, older in pairwise(newest_first):
            if not older.active and newer.created_at + grace <= now:
                await self.q.keys.retire(session, older.kid, commit=False)
                self.q.audit.write(
                    session,
                    Events.KEY_RETIRED,
                    realm_id=realm_id,
                    details={"kid": older.kid, "automatic": True},
                )
                gone += 1
        if gone:
            await session.commit()  # SRV-049: the retirements and their audit rows commit together
            await self.q.keys.changed(session)
        return gone

    def _grace(self) -> int:
        cfg = self.q.config
        return max(MIN_GRACE, 2 * max(cfg.access_ttl, cfg.oidc_id_token_ttl))

    async def _live(self, session: AsyncSession, realm_id: uuid.UUID) -> list[SigningKey]:
        return list(
            (
                await session.execute(
                    select(SigningKey)
                    .where(SigningKey.realm_id == realm_id, SigningKey.retired_at.is_(None))
                    .order_by(SigningKey.created_at.desc(), SigningKey.kid)
                )
            )
            .scalars()
            .all()
        )
