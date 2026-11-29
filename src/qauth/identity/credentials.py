# SPDX-License-Identifier: Apache-2.0
"""Changing and resetting passwords."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import AuthError, Conflict, InvalidCredentials, NotFound, WeakPassword
from ..models import EmailToken, PasswordHistory, User
from ..principal import Principal
from .impersonation import forbid_impersonated
from .passwords import generate_password

if TYPE_CHECKING:
    import uuid

    from ..app import Qauth


class Credentials:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def apply_password(
        self,
        session: AsyncSession,
        user: User,
        new_password: str,
        *,
        temporary: bool = False,
        breached: bool | None = None,
    ) -> None:
        """Set a new password: rules, history, timestamp. No commit. Used by every path that
        sets a password (change, reset, admin reset) so they all obey the same policy. `breached`
        is the breach service's answer when the caller fetched it before taking a row lock."""
        q = self.q
        rules = await q.realms.password_rules(session, user.realm_id)  # this person's pool
        history = rules.history
        await q.check_password(new_password, user.email, policy=rules.policy, breached=breached)
        if user.password_hash and await asyncio.to_thread(
            q.hasher.verify, user.password_hash, new_password
        ):
            raise AuthError("password_unchanged", status=422)
        if history > 0:
            recent = (
                (
                    await session.execute(
                        select(PasswordHistory.password_hash)
                        .where(PasswordHistory.user_id == user.id)
                        .order_by(PasswordHistory.created_at.desc())
                        .limit(history)
                    )
                )
                .scalars()
                .all()
            )
            if any([await asyncio.to_thread(q.hasher.verify, old, new_password) for old in recent]):
                raise WeakPassword(["recently_used"])
            # keep only the newest `history` hashes, counting the one added below
            stale = (
                select(PasswordHistory.id)
                .where(PasswordHistory.user_id == user.id)
                .order_by(PasswordHistory.created_at.desc(), PasswordHistory.id.desc())
                .offset(history - 1)
            )
            await session.execute(
                delete(PasswordHistory).where(PasswordHistory.id.in_(select(stale.subquery().c.id)))
            )
            if user.password_hash:
                session.add(
                    PasswordHistory(
                        user_id=user.id, password_hash=user.password_hash, created_at=q.clock()
                    )
                )
        else:  # history was lowered to 0: old hashes must not linger
            await session.execute(delete(PasswordHistory).where(PasswordHistory.user_id == user.id))
        user.password_hash = await asyncio.to_thread(q.hasher.hash, new_password)
        user.password_changed_at = q.clock()
        user.must_change_password = temporary
        # a reset link mailed earlier must not set the password again after this one, and a
        # pending email change (asked for with the old password) must not outlive it (SEC-439)
        await session.execute(
            update(EmailToken)
            .where(
                EmailToken.user_id == user.id,
                EmailToken.purpose.in_(("reset_password", "change_email")),
                EmailToken.used_at.is_(None),
            )
            .values(used_at=q.clock())
        )

    async def check_current_password(
        self,
        session: AsyncSession,
        user: User,
        password: str,
        *,
        event: str,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Verify the password of a signed-in person before a sensitive change, on the same
        throttle as `change_password` (one budget for all of them), so a stolen session cannot
        guess it. The caller holds the user row locked. Raises InvalidCredentials."""
        q, cfg = self.q, self.q.config
        now = q.clock()
        key = f"pwchange:{user.id.hex}"
        locked = await q.stores.throttle.check(session, key, now)
        ok = await asyncio.to_thread(q.hasher.verify_or_dummy, user.password_hash, password)
        if locked is None and ok:
            return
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
            event,
            outcome="failure",
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"reason": "locked" if locked else "bad_current_password"},
        )
        await session.commit()
        raise InvalidCredentials()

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
        forbid_impersonated(principal)
        q, cfg = self.q, self.q.config
        now = q.clock()
        key = f"pwchange:{principal.user_id.hex}"
        breached = await q.lookup_breach(new_password)  # before the row lock: no lock over the call
        user = await session.get(User, principal.user_id, with_for_update={"key_share": True})
        if user is None:
            raise NotFound("user_not_found")
        # checked only now: with the row locked, parallel guesses queue up and each sees the last
        locked = await q.stores.throttle.check(session, key, now)
        stored = user.password_hash
        ok = await asyncio.to_thread(q.hasher.verify_or_dummy, stored, current_password)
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
                actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
                ctx=ctx,
                details={"reason": "locked" if locked else "bad_current_password"},
            )
            await session.commit()
            raise InvalidCredentials()
        await q.mfa.require_code(session, user, mfa_code, ctx, principal)  # no-op without MFA
        await self.apply_password(session, user, new_password, breached=breached)
        await q.stores.throttle.reset(session, key)
        revoked = await q.sessions.revoke_user_sessions(
            session,
            user.id,
            "password_changed",
            keep=principal.session_id,
            ctx=ctx,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            commit=False,
        )
        tokens = await q.api_tokens.revoke_all_for_user(
            session,
            user.id,
            reason="password_changed",
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            commit=False,
        )
        q.audit.write(
            session,
            Events.PASSWORD_CHANGED,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"sessions_revoked": len(revoked), "api_tokens_revoked": tokens},
        )
        q.recovery.alert(
            session,
            user,
            "Your password was changed",
            "The password of your account was just changed.",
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
        user = await session.get(User, user_id, with_for_update={"key_share": True})
        if user is None:
            raise NotFound("user_not_found")
        if user.password_hash is None:  # an SSO-only account must not quietly gain password login
            await session.rollback()
            raise Conflict("no_password_account")
        rules = await q.realms.password_rules(session, user.realm_id)
        password = new_password or generate_password(max(16, rules.policy.min_length))
        await self.apply_password(session, user, password, temporary=True)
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
        q.recovery.alert(
            session,
            user,
            "Your password was reset by an administrator",
            "An administrator set a temporary password on your account and ended your sessions.",
        )
        await session.commit()
        await q.sessions.notify_revoked(revoked, user.id, "password_reset")
        return password
