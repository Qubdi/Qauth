# SPDX-License-Identifier: Apache-2.0
"""Token introspection (in the spirit of RFC 7662) for products that must not wait for an access
token to expire. A product sends a token it received from a client; qauth answers, from the
database, whether it is still valid and who it belongs to."""

from __future__ import annotations

import hmac
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_CONTEXT
from ..config import RequestContext
from ..errors import AuthError, InvalidToken
from ..models import OidcClient
from ..tokens import hash_token

if TYPE_CHECKING:
    from ..app import Qauth


class Introspection:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def check_caller(
        self,
        session: AsyncSession,
        presented: str,
        ctx: RequestContext = NO_CONTEXT,
        *,
        client_id: str | None = None,
    ) -> str | None:
        """The product proves itself with a secret. Either the instance-wide `introspection_secret`
        (a trusted backend: sees every project), or, with `client_id`, that project's own client
        secret (sees only that project). Returns the project's client_id for the second kind, so
        `introspect` can limit the answer. Wrong guesses are throttled per address, and a missing
        setting looks like a missing endpoint."""
        q, cfg = self.q, self.q.config
        secret = cfg.introspection_secret
        if not secret and client_id is None:
            raise AuthError("not_available", status=404)
        key = "introspect:" + q.keyed.hash(ctx.ip_key)
        now = q.clock()
        # SEC-435: the lock throttles failures only; a valid secret still works from a locked address.
        locked = await q.stores.throttle.check(session, key, now) is not None
        if client_id is not None:
            client = (
                await session.execute(select(OidcClient).where(OidcClient.client_id == client_id))
            ).scalar_one_or_none()
            stored = client.secret_hash if client and client.secret_hash else hash_token("none")
            good = hmac.compare_digest(stored, hash_token(presented)) and bool(presented)
            ok = good and client is not None and client.enabled and client.secret_hash is not None
        else:
            ok = bool(secret) and hmac.compare_digest(presented.encode(), (secret or "").encode())
        if not ok:
            if locked:
                await session.commit()
                raise AuthError("rate_limited", status=429, retry_after=cfg.login_window)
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
        return client_id

    async def introspect(
        self,
        session: AsyncSession,
        token: str,
        ctx: RequestContext = NO_CONTEXT,
        *,
        project: str | None = None,
    ) -> dict[str, Any]:
        """`{"active": false}` for anything not valid right now (expired, revoked, disabled
        owner, wrong type, garbage), and never any reason why. For a valid token: who, which
        session, and (for QAuth's own people) the roles they hold. A project caller (`project`) is
        told about members of that project only, and gets no roles: an app keeps its own."""
        try:
            principal = await self.q.authenticate(session, token, ctx=ctx)
        except InvalidToken:
            return {"active": False}
        if project is not None and not await self.q.projects.is_member(
            session, principal.user_id, project
        ):
            return {"active": False}  # not their person: no answer that tells them apart
        if project is not None and (
            principal.is_admin
            or principal.impersonator_id is not None
            or (principal.kind == "token" and principal.bound_scope != ("project", project))
        ):
            # SEC-334: an app is told about its own people's sessions and about API tokens made
            # for it (bound to the project), not about administrator or support sessions, or an
            # unbound API token with its scopes, even when the owner is a member
            return {"active": False}
        user = await self.q.accounts.get(session, principal.user_id)
        answer: dict[str, Any] = {
            "active": True,
            "sub": str(principal.user_id),
            "token_type": principal.kind,
            "email": user.email,
            "is_admin": principal.is_admin,
            "restricted": principal.restricted,
        }
        if project is None:
            answer["roles"] = [
                {"role": a.role, "scope_type": a.scope_type, "scope_id": a.scope_id}
                for a in await self.q.rbac.list_assignments(session, user_id=principal.user_id)
            ]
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
