# SPDX-License-Identifier: Apache-2.0
"""Account export and deletion (privacy requests)."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import events
from .audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from .config import RequestContext
from .errors import InvalidCredentials, NotFound
from .impersonation import forbid_impersonated
from .models import (
    ApiToken,
    AuditLog,
    AuthIdentity,
    AuthSession,
    EmailToken,
    Invitation,
    KnownAddress,
    PasswordHistory,
    RecoveryCode,
    RefreshToken,
    RoleAssignment,
    User,
    WebAuthnCredential,
)
from .principal import Principal

if TYPE_CHECKING:
    from .app import Qauth

EXPORT_AUDIT_LIMIT = 2000


class Privacy:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def export_user(self, session: AsyncSession, user_id: uuid.UUID) -> dict[str, Any]:
        """Everything qauth holds about a person, as plain data. Never includes password hashes,
        MFA secrets, recovery codes or token secrets (they are not readable even to us)."""
        user = await session.get(User, user_id)
        if user is None:
            raise NotFound("user_not_found")

        async def rows(model: Any, *where: Any) -> list[Any]:
            return list((await session.execute(select(model).where(*where))).scalars())

        history = await self.q.audit.history_for_user(session, user_id, limit=200)
        about = list(
            (
                await session.execute(
                    select(AuditLog)
                    .where(AuditLog.actor_id == str(user_id))
                    .order_by(AuditLog.id.desc())
                    .limit(EXPORT_AUDIT_LIMIT)
                )
            ).scalars()
        )
        by_id = {r.id: r for r in [*history, *about]}
        return {
            "exported_at": self.q.clock().isoformat(),
            "profile": {
                "id": str(user.id),
                "email": user.email,
                "display_name": user.display_name,
                "status": user.status,
                "is_admin": user.is_admin,
                "email_verified": user.email_verified,
                "mfa_enabled": user.mfa_enabled,
                "created_at": user.created_at.isoformat(),
                "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
                "password_changed_at": user.password_changed_at.isoformat()
                if user.password_changed_at
                else None,
            },
            "roles": [
                {"role": r.role, "scope_type": r.scope_type, "scope_id": r.scope_id}
                for r in await rows(RoleAssignment, RoleAssignment.user_id == user_id)
            ],
            "sessions": [
                {
                    "id": str(s.id),
                    "created_at": s.created_at.isoformat(),
                    "last_seen_at": s.last_seen_at.isoformat(),
                    "ip": s.ip,
                    "user_agent": s.user_agent,
                    "revoked_at": s.revoked_at.isoformat() if s.revoked_at else None,
                }
                for s in await rows(AuthSession, AuthSession.user_id == user_id)
            ],
            "api_tokens": [
                {
                    "id": str(t.id),
                    "name": t.name,
                    "scopes": t.scopes,
                    "created_at": t.created_at.isoformat(),
                    "revoked": t.revoked_at is not None,
                }
                for t in await rows(ApiToken, ApiToken.user_id == user_id)
            ],
            "security_keys": [
                {"name": w.name, "created_at": w.created_at.isoformat()}
                for w in await rows(WebAuthnCredential, WebAuthnCredential.user_id == user_id)
            ],
            "sign_in_providers": [
                {"provider_id": str(i.provider_id), "email": i.email}
                for i in await rows(AuthIdentity, AuthIdentity.user_id == user_id)
            ],
            "invitations_created": [
                {"id": str(i.id), "role": i.role, "created_at": i.created_at.isoformat()}
                for i in await rows(Invitation, Invitation.created_by == user_id)
            ],
            "audit_events": [
                {
                    "id": r.id,
                    "occurred_at": r.occurred_at.isoformat(),
                    "event": r.event,
                    "outcome": r.outcome,
                    "ip": r.ip,
                    "user_agent": r.user_agent,
                }
                for r in sorted(by_id.values(), key=lambda r: r.id, reverse=True)
            ],
        }

    async def delete_self(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        password: str,
        mfa_code: str | None = None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """A person erases their own account: password (throttled) and, with MFA, a code."""
        forbid_impersonated(principal)
        q, cfg = self.q, self.q.config
        user = await session.get(User, principal.user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        key = f"selfdelete:{user.id.hex}"
        now = q.clock()
        locked = await q.stores.throttle.check(session, key, now)
        if locked is not None or not q.hasher.verify_or_dummy(user.password_hash, password):
            if locked is None:
                await q.stores.throttle.fail(
                    session,
                    key,
                    limit=cfg.login_attempts,
                    window=cfg.login_window,
                    lockout=cfg.lockout_seconds,
                    now=now,
                )
            await session.commit()
            raise InvalidCredentials()
        await q.mfa.require_code(session, user, mfa_code, ctx, principal)
        await self.delete_user(
            session, user.id, actor=Actor("user", str(user.id), user.email), ctx=ctx
        )

    async def delete_user(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Erase an account. Its sessions, tokens, roles, MFA and identities are removed, and the
        audit trail is kept but anonymized: the person's id and email become a one-way pseudonym
        and their address and browser details are blanked. Never the last active admin."""
        q = self.q
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if user.is_admin and user.status == "active":
            await q.accounts._require_another_admin(session, user)
        pseudonym = "deleted:" + q.keyed.hash(str(user_id))[:20]
        sids = list(
            (
                await session.execute(select(AuthSession.id).where(AuthSession.user_id == user_id))
            ).scalars()
        )
        live = list(
            (
                await session.execute(
                    select(AuthSession.id).where(
                        AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
                    )
                )
            ).scalars()
        )
        if sids:
            await session.execute(delete(RefreshToken).where(RefreshToken.session_id.in_(sids)))
        for model in (
            AuthSession,
            RecoveryCode,
            KnownAddress,
            ApiToken,
            RoleAssignment,
            EmailToken,
            PasswordHistory,
            WebAuthnCredential,
            AuthIdentity,
        ):
            await session.execute(delete(model).where(model.user_id == user_id))  # type: ignore[attr-defined]
        await session.execute(
            update(Invitation).where(Invitation.created_by == user_id).values(created_by=None)
        )
        await session.execute(
            update(AuditLog)
            .where(AuditLog.actor_id == str(user_id))
            .values(actor_id=pseudonym, actor_email="", ip="", user_agent="")
        )
        await session.execute(
            update(AuditLog).where(AuditLog.target_id == str(user_id)).values(target_id=pseudonym)
        )
        await session.delete(user)
        q.audit.write(
            session,
            Events.USER_DELETED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=pseudonym,
            details={"sessions_ended": len(live)},
        )
        await session.commit()
        await q.sessions.notify_revoked(live, user_id, "user_deleted")
        await q.events.emit(events.USER_DELETED, user_id=user_id)
