# SPDX-License-Identifier: Apache-2.0
"""Step-up authentication: re-enter credentials before a sensitive action.

The proof lives on the session row (`step_up_at`), not in the access token, so revoking the
session removes it immediately and it can never be copied to another device.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import AuthError, Forbidden, InvalidCredentials, InvalidToken
from ..identity.impersonation import forbid_impersonated
from ..models import AuthSession, User
from ..principal import Principal
from .assurance import AAL2

if TYPE_CHECKING:
    from datetime import datetime

    from ..app import Qauth


class StepUp:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    def is_fresh(self, principal: Principal, max_age: int | None = None) -> bool:
        """True if the session stepped up within `max_age` seconds (default: `step_up_ttl`)."""
        if principal.kind != "user" or principal.step_up_at is None:
            return False
        window = timedelta(seconds=self.q.config.step_up_ttl if max_age is None else max_age)
        return self.q.clock() - principal.step_up_at <= window

    def require(self, principal: Principal, max_age: int | None = None) -> None:
        """Raise `step_up_required` unless the person recently re-entered their credentials.
        API tokens can never step up, so they cannot do actions that need it."""
        if principal.kind != "user":
            raise Forbidden("step_up_not_available_for_tokens")
        if not self.is_fresh(principal, max_age):
            raise AuthError("step_up_required", status=403)

    async def perform(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        password: str,
        mfa_code: str | None = None,
        ctx: RequestContext = NO_CONTEXT,
        webauthn_state: str | None = None,
        webauthn: dict[str, Any] | None = None,
    ) -> datetime:
        """Check the password (and an MFA code when enabled) and start the step-up window."""
        forbid_impersonated(principal)
        q, cfg = self.q, self.q.config
        if principal.kind != "user" or principal.session_id is None:
            raise Forbidden("step_up_not_available_for_tokens")
        now = q.clock()
        key = f"stepup:{principal.user_id.hex}"
        user = await session.get(User, principal.user_id, with_for_update={"key_share": True})
        sess = await session.get(
            AuthSession, principal.session_id, with_for_update={"key_share": True}
        )
        if user is None or sess is None or sess.revoked_at is not None:
            raise InvalidToken()
        # checked only now: with the row locked, parallel guesses queue up and each sees the last
        locked = await q.stores.throttle.check(session, key, now)
        actor = Actor("user", str(user.id), user.email, realm_id=_realm_of(user))
        ok = await asyncio.to_thread(q.hasher.verify_or_dummy, user.password_hash, password)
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
                Events.STEP_UP,
                outcome="failure",
                actor=actor,
                ctx=ctx,
                details={"reason": "locked" if locked else "bad_password"},
            )
            await session.commit()
            raise InvalidCredentials()
        if webauthn is not None and webauthn_state is not None and user.mfa_enabled:
            try:  # a security key assertion stands in for the code
                await q.passkeys.verify_assertion(
                    session, user, "", webauthn, state_token=webauthn_state
                )
            except (InvalidCredentials, InvalidToken):
                await q.stores.throttle.fail(
                    session,
                    key,
                    limit=cfg.login_attempts,
                    window=cfg.login_window,
                    lockout=cfg.lockout_seconds,
                    now=now,
                )
                await session.commit()
                raise InvalidCredentials() from None
        else:
            await q.mfa.require_code(session, user, mfa_code, ctx)
        await q.stores.throttle.reset(session, key)
        sess.step_up_at = now
        if user.mfa_enabled:  # a second factor was just proved, so the session now has two
            sess.aal = max(sess.aal, AAL2)
        q.audit.write(
            session,
            Events.STEP_UP,
            actor=actor,
            ctx=ctx,
            target_type="session",
            target_id=str(sess.id),
        )
        await session.commit()
        return now
