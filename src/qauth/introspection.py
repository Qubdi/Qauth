# SPDX-License-Identifier: Apache-2.0
"""Token introspection (in the spirit of RFC 7662) for products that must not wait for an access
token to expire. A product sends a token it received from a client; qauth answers, from the
database, whether it is still valid and who it belongs to."""

from __future__ import annotations

import hmac
from typing import TYPE_CHECKING, Any

from sqlalchemy.ext.asyncio import AsyncSession

from .audit import NO_CONTEXT
from .config import RequestContext
from .errors import AuthError, InvalidToken

if TYPE_CHECKING:
    from .app import Qauth


class Introspection:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    def enabled(self) -> bool:
        return bool(self.q.config.introspection_secret)

    async def check_caller(
        self, session: AsyncSession, presented: str, ctx: RequestContext = NO_CONTEXT
    ) -> None:
        """The product proves itself with the shared secret. Wrong guesses are throttled per
        address, and a missing setting looks like a missing endpoint."""
        q, cfg = self.q, self.q.config
        secret = cfg.introspection_secret
        if not secret:
            raise AuthError("not_available", status=404)
        key = "introspect:" + q.keyed.hash(ctx.ip or "unknown")
        now = q.clock()
        if await q.stores.throttle.check(session, key, now) is not None:
            await session.commit()
            raise AuthError("rate_limited", status=429, retry_after=cfg.login_window)
        if not hmac.compare_digest(presented.encode(), secret.encode()):
            await q.stores.throttle.fail(
                session,
                key,
                limit=cfg.login_attempts,
                window=cfg.login_window,
                lockout=cfg.lockout_seconds,
                now=now,
            )
            await session.commit()
            raise InvalidToken()

    async def introspect(
        self, session: AsyncSession, token: str, ctx: RequestContext = NO_CONTEXT
    ) -> dict[str, Any]:
        """`{"active": false}` for anything not valid right now (expired, revoked, disabled
        owner, wrong type, garbage), and never any reason why. For a valid token: who, which
        session, and the roles they hold."""
        try:
            principal = await self.q.authenticate(session, token, ctx=ctx)
        except InvalidToken:
            return {"active": False}
        assignments = await self.q.rbac.list_assignments(session, user_id=principal.user_id)
        user = await self.q.accounts.get(session, principal.user_id)
        answer: dict[str, Any] = {
            "active": True,
            "sub": str(principal.user_id),
            "token_type": principal.kind,
            "email": user.email,
            "is_admin": principal.is_admin,
            "restricted": principal.restricted,
            "roles": [
                {"role": a.role, "scope_type": a.scope_type, "scope_id": a.scope_id}
                for a in assignments
            ],
        }
        if principal.session_id is not None:
            answer["sid"] = str(principal.session_id)
        if principal.impersonator_id is not None:
            answer["imp"] = str(principal.impersonator_id)
        if principal.kind == "token":
            answer["token_id"] = str(principal.token_id)
            answer["scopes"] = sorted(principal.scopes or ())
            if principal.bound_scope:
                answer["bound_scope"] = {
                    "type": principal.bound_scope[0],
                    "id": principal.bound_scope[1],
                }
        return answer
