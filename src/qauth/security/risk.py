# SPDX-License-Identifier: Apache-2.0
"""Risk-based sign-in: notice a sign-in from somewhere new, and ask for more.

Three things can be unusual about a sign-in, judged against the places this person has signed in
from before (kept as keyed hashes, for `known_address_days`):

- **address**: the network address is not one they used lately (this already sent an alert);
- **device**: the browser has no device cookie QAuth gave this person (an app with its own screens
  keeps the id itself and sends it as `device_id`);
- **country**: the country, taken from the header `country_header` names, is a new one.

A person with no history of a kind is never flagged for it, so the first sign-in, and the first
one after this is turned on, is not an alarm. Each pool (QAuth's own people, a group, an app's own
people) chooses what to do about it:

- `notify` (the default): email the person that a sign-in came from somewhere new;
- `challenge`: the same, and for someone without two-step verification a new device or country must
  also enter a code sent to their verified email before the sign-in is complete;
- `off`: do neither.

Someone who has two-step verification already gives a second step every time, so for them only the
notice is added. A passkey is already two factors, and single sign-on is the provider's business.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError
from ..models import INSTANCE_REALM_ID, InstanceSetting, KnownSignal, User

if TYPE_CHECKING:
    from ..app import Qauth

MODES = ("off", "notify", "challenge")
KEY = "risk:"  # InstanceSetting key prefix: the choice of one pool
MAX_DEVICES = 20  # remembered devices per person; the oldest go first


@dataclass(frozen=True)
class Risk:
    mode: str
    new_address: bool = False
    new_device: bool = False
    new_country: bool = False

    @property
    def unusual(self) -> bool:
        return self.new_address or self.new_device or self.new_country

    @property
    def challenging(self) -> bool:
        """Worth a code: a new device or country (a changed address alone is too common)."""
        return self.mode == "challenge" and (self.new_device or self.new_country)

    def reasons(self) -> list[str]:
        return [
            name
            for name, on in (
                ("new address", self.new_address),
                ("new device", self.new_device),
                ("new country", self.new_country),
            )
            if on
        ]


class RiskService:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- the pool's choice ----

    async def policy(self, session: AsyncSession, realm_id: uuid.UUID) -> dict[str, Any]:
        row = await session.get(InstanceSetting, f"{KEY}{realm_id}")
        mode = row.value.get("mode") if row is not None else None
        return {"mode": mode if mode in MODES else "notify", "country_known": bool(self.q.config.country_header)}

    async def set_policy(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        mode: str,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        if mode not in MODES:
            raise AuthError("invalid_risk_mode", status=422)
        if mode == "challenge" and not await self.q.email.enabled(session):
            from ..errors import Conflict

            raise Conflict("email_not_set_up")  # the code travels by email
        row = await session.get(InstanceSetting, f"{KEY}{realm_id}")
        if row is None:
            session.add(InstanceSetting(key=f"{KEY}{realm_id}", value={"mode": mode}))
        else:
            row.value = {"mode": mode}
        self.q.audit.write(
            session,
            Events.RISK_SETTINGS,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            target_type="risk",
            details={"mode": mode},
        )
        await session.commit()
        return await self.policy(session, realm_id)

    # ---- judging one sign-in ----

    def _hash(self, kind: str, value: str) -> str:
        return self.q.keyed.hash(f"{kind}:{value}")

    async def _seen(
        self, session: AsyncSession, user: User, kind: str, value: str
    ) -> tuple[bool, bool]:
        """(this value is known and recent, the person has any history of this kind)."""
        cutoff = self.q.clock() - timedelta(days=self.q.config.known_address_days)
        rows = (
            await session.execute(
                select(KnownSignal.value_hash, KnownSignal.last_success).where(
                    KnownSignal.user_id == user.id, KnownSignal.kind == kind
                )
            )
        ).all()
        mine = set(self.q.keyed.hashes(f"{kind}:{value}"))
        known = any(h in mine and seen > cutoff for h, seen in rows)
        return known, bool(rows)

    async def assess(
        self, session: AsyncSession, user: User, ctx: RequestContext, *, address_new: bool
    ) -> Risk:
        """`address_new` comes from the address check sign-in already makes (it knows the history)."""
        mode = (await self.policy(session, user.realm_id))["mode"]
        if mode == "off":
            return Risk(mode)
        new_device = new_country = False
        if mode == "challenge":  # only a pool that asked for it: a client with no cookie looks new
            known, history = await self._seen(session, user, "device", ctx.device or "-")
            if history and not (ctx.device and known):
                new_device = True  # no cookie at all counts: it is how a thief's browser looks
        if ctx.country:
            known, history = await self._seen(session, user, "country", ctx.country)
            new_country = history and not known
        return Risk(mode, address_new, new_device, new_country)

    async def remember(self, session: AsyncSession, user: User, ctx: RequestContext) -> str:
        """Once a sign-in is complete: note its device and country. Returns the device id to hand
        back to the browser (the one it sent, or a new one)."""
        if (await self.policy(session, user.realm_id))["mode"] == "off":
            return ctx.device or ""  # nobody judges devices or countries here, so none is recorded
        device = ctx.device or secrets.token_urlsafe(32)
        now = self.q.clock()
        wanted = [("device", device)] + ([("country", ctx.country)] if ctx.country else [])
        for kind, value in wanted:
            h = self._hash(kind, value)
            row = await session.get(KnownSignal, (user.id, kind, h))
            if row is not None:
                row.last_success = now
                continue
            try:
                async with session.begin_nested():
                    session.add(KnownSignal(user_id=user.id, kind=kind, value_hash=h, last_success=now))
            except IntegrityError:
                pass  # another request remembered it first
        await session.flush()
        count = (
            await session.execute(
                select(func.count())
                .select_from(KnownSignal)
                .where(KnownSignal.user_id == user.id, KnownSignal.kind == "device")
            )
        ).scalar_one()
        if count > MAX_DEVICES:
            oldest = (
                await session.execute(
                    select(KnownSignal.value_hash)
                    .where(KnownSignal.user_id == user.id, KnownSignal.kind == "device")
                    .order_by(KnownSignal.last_success)
                    .limit(count - MAX_DEVICES)
                )
            ).scalars().all()
            await session.execute(
                delete(KnownSignal).where(
                    KnownSignal.user_id == user.id,
                    KnownSignal.kind == "device",
                    KnownSignal.value_hash.in_(list(oldest)),
                )
            )
        return device

    # ---- the code sent by email ----

    def new_code(self, user: User) -> tuple[str, str]:
        """A six-digit code and what the sign-in ticket holds to check it (a keyed hash)."""
        code = f"{secrets.randbelow(1_000_000):06d}"
        return code, self.q.keyed.hash(f"riskcode:{user.id}:{code}")

    def code_matches(self, user: User, code: str, expected: str) -> bool:
        import hmac

        clean = "".join(ch for ch in code if ch.isdigit())
        return len(clean) == 6 and any(
            hmac.compare_digest(h, expected) for h in self.q.keyed.hashes(f"riskcode:{user.id}:{clean}")
        )

    async def can_challenge(self, session: AsyncSession, user: User) -> bool:
        """A code can only go to an address that is the person's: verified, with email working."""
        return bool(user.email_verified and await self.q.email.enabled(session))


__all__ = ["INSTANCE_REALM_ID", "MODES", "Risk", "RiskService"]
