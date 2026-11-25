# SPDX-License-Identifier: Apache-2.0
"""Support impersonation: an instance admin signs in as a user, briefly and visibly.

Off by default. When on: only instance admins, only with a fresh step-up and a written reason,
never as another admin or as oneself, a hard time limit with no refresh token, a notice to the
person, and every account-security action (password, MFA, tokens, sign-out, deletion) is refused
while impersonating. Both ends are written to the audit log.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING

from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError, Conflict, Forbidden, NotFound
from ..models import AuthSession, User
from ..principal import Principal

if TYPE_CHECKING:
    from ..app import Qauth

MIN_REASON = 8


@dataclass(frozen=True)
class ImpersonationResult:
    access_token: str
    expires_in: int
    session_id: uuid.UUID


def forbid_impersonated(principal: Principal) -> None:
    """Call at the top of anything that changes a person's security settings."""
    if principal.impersonator_id is not None:
        raise Forbidden("not_while_impersonating")


class Impersonation:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def start(
        self,
        session: AsyncSession,
        admin: Principal,
        target_id: uuid.UUID,
        *,
        reason: str,
        ctx: RequestContext = NO_CONTEXT,
    ) -> ImpersonationResult:
        q, cfg = self.q, self.q.config
        if not cfg.impersonation_enabled:
            raise Forbidden("impersonation_disabled")
        if admin.kind != "user" or not admin.is_admin or admin.impersonator_id or admin.restricted:
            raise Forbidden("impersonation_not_allowed")
        q.stepup.require(admin)
        reason = reason.strip()
        if not MIN_REASON <= len(reason) <= 300:
            raise AuthError("reason_required", status=422)
        target = await session.get(User, target_id)
        if target is None or target.realm_id != admin.realm_id:  # an app's people are off limits
            raise NotFound("user_not_found")
        if target.id == admin.user_id:
            raise Conflict("cannot_modify_self")
        if target.is_admin:
            raise Forbidden("cannot_impersonate_admin")
        if target.status != "active":
            raise Conflict("user_disabled")
        now = q.clock()
        sess = AuthSession(
            user_id=target.id,
            sv=target.session_version,
            created_at=now,
            last_seen_at=now,
            user_agent=ctx.user_agent[:400],
            ip=ctx.ip[:64],
            impersonator_id=admin.user_id,
            expires_at=now + timedelta(seconds=cfg.impersonation_ttl),
        )
        session.add(sess)
        await session.flush()
        ring = await q.keys.ring(session, target.realm_id)
        token = q.keys.issue(
            ring,
            sub=str(target.id),
            typ="access",
            ttl=cfg.impersonation_ttl,
            claims={"sid": str(sess.id), "sv": sess.sv, "imp": str(admin.user_id)},
        )
        actor = Actor("user", str(admin.user_id), admin.email)
        q.audit.write(
            session,
            Events.IMPERSONATION_STARTED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(target.id),
            details={"reason": reason, "session_id": str(sess.id)},
        )
        q.recovery.alert(
            session,
            target,
            "An administrator signed in as you",
            f"An administrator signed in to your account for support (reason: {reason}).",
        )
        await session.commit()
        return ImpersonationResult(token, cfg.impersonation_ttl, sess.id)

    async def stop(
        self, session: AsyncSession, principal: Principal, *, ctx: RequestContext = NO_CONTEXT
    ) -> None:
        """End an impersonation session (it also ends by itself at the time limit)."""
        if principal.impersonator_id is None or principal.session_id is None:
            raise Conflict("not_impersonating")
        admin = await session.get(User, principal.impersonator_id)
        live = await self.q.sessions._mark_revoked(
            session, [principal.session_id], "impersonation_ended", ctx, NO_ACTOR
        )
        self.q.audit.write(
            session,
            Events.IMPERSONATION_ENDED,
            actor=Actor("user", str(principal.impersonator_id), admin.email if admin else ""),
            ctx=ctx,
            target_type="user",
            target_id=str(principal.user_id),
        )
        await session.commit()  # the revoke and its audit row land together
        await self.q.sessions.notify_revoked(live, principal.user_id, "impersonation_ended")
