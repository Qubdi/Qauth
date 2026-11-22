# SPDX-License-Identifier: Apache-2.0
"""Changing and resetting passwords."""

from __future__ import annotations

import secrets
from typing import TYPE_CHECKING

from sqlalchemy.ext.asyncio import AsyncSession

from .audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from .config import RequestContext
from .errors import AuthError, InvalidCredentials, NotFound
from .models import User
from .principal import Principal

if TYPE_CHECKING:
    import uuid

    from .app import Qauth


class Credentials:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def change_password(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        current_password: str,
        new_password: str,
        mfa_code: str | None = None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Change your own password. Needs the current one, which is throttled, so a stolen
        session cannot be used to guess it. All other sessions end in the same transaction."""
        q, cfg = self.q, self.q.config
        now = q.clock()
        key = f"pwchange:{principal.user_id.hex}"
        locked = await q.stores.throttle.check(session, key, now)
        user = await session.get(User, principal.user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        stored = user.password_hash
        ok = q.hasher.verify_or_dummy(stored, current_password)
        if locked is not None or not ok:
            if locked is None:
                await q.stores.throttle.fail(
                    session,
                    key,
                    limit=cfg.login_attempts,
                    window=cfg.login_window,
                    lockout=cfg.lockout_seconds,
                    now=now,
                )
            q.audit.write(
                session,
                Events.PASSWORD_CHANGED,
                outcome="failure",
                actor=Actor("user", str(user.id), user.email),
                ctx=ctx,
                details={"reason": "locked" if locked else "bad_current_password"},
            )
            await session.commit()
            raise InvalidCredentials()
        await q.mfa.require_code(session, user, mfa_code, ctx)  # no-op without MFA
        q.policy.assert_ok(new_password, user.email)
        if q.hasher.verify(stored or "", new_password):
            raise AuthError("password_unchanged", status=422)

        user.password_hash = q.hasher.hash(new_password)
        user.must_change_password = False
        await q.stores.throttle.reset(session, key)
        revoked = await q.sessions.revoke_user_sessions(
            session,
            user.id,
            "password_changed",
            keep=principal.session_id,
            ctx=ctx,
            actor=Actor("user", str(user.id), user.email),
            commit=False,
        )
        q.audit.write(
            session,
            Events.PASSWORD_CHANGED,
            actor=Actor("user", str(user.id), user.email),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"sessions_revoked": len(revoked)},
        )
        await session.commit()
        await q.sessions.notify_revoked(revoked, user.id, "password_changed")

    async def admin_reset_password(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        new_password: str | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> str:
        """Set a temporary password (generated unless one is given), end all of the person's
        sessions and require a new password at the next sign-in. Returns the temporary password,
        which the admin hands over once. This is the reset path when no SMTP is configured."""
        q = self.q
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        password = new_password or secrets.token_urlsafe(max(12, q.config.password_min_length))
        q.policy.assert_ok(password, user.email)
        user.password_hash = q.hasher.hash(password)
        user.must_change_password = True
        revoked = await q.sessions.revoke_user_sessions(
            session, user.id, "password_reset", ctx=ctx, actor=actor, commit=False
        )
        # a reset implies the old password may be known to someone else: tokens go too
        await q.api_tokens.revoke_all_for_user(
            session, user.id, reason="password_reset", actor=actor, ctx=ctx, commit=False
        )
        q.audit.write(
            session,
            Events.PASSWORD_RESET_BY_ADMIN,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"sessions_revoked": len(revoked)},
        )
        await session.commit()
        await q.sessions.notify_revoked(revoked, user.id, "password_reset")
        return password
