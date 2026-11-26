# SPDX-License-Identifier: Apache-2.0
"""API tokens: `q_<prefix>_<secret>`. Only a hash of the secret is stored."""

from __future__ import annotations

import hmac
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..authz import Scope
from ..config import RequestContext
from ..errors import AuthError, Forbidden, InvalidToken, NotFound
from ..models import INSTANCE_REALM_ID, ApiToken, User
from ..principal import Principal
from ..tenancy.rbac import is_pattern
from ..tokens import hash_token, new_opaque_token
from .impersonation import forbid_impersonated

if TYPE_CHECKING:
    from ..app import Qauth

_PREFIX_LEN = 8
MAX_NAME = 120


class ApiTokens:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    def looks_like_token(self, value: str) -> bool:
        return value.startswith(self.q.config.api_token_prefix + "_") and value.count("_") >= 2

    def _parse(self, value: str) -> tuple[str, str] | None:
        parts = value.split("_", 2)
        if len(parts) != 3 or parts[0] != self.q.config.api_token_prefix:
            return None
        if len(parts[1]) != _PREFIX_LEN or not parts[2]:
            return None
        return parts[1], parts[2]

    def _validate_scopes(self, scopes: list[str]) -> frozenset[str]:
        if not scopes:
            raise AuthError("invalid_scope", status=422)
        for scope in scopes:
            known = (
                scope == "*"
                or (
                    is_pattern(scope)
                    and any(p.startswith(scope[:-1]) for p in self.q.registry.describe())
                )
                or self.q.registry.is_known(scope)
            )
            if not known:
                raise AuthError("invalid_scope", status=422, scope=scope)
        return frozenset(scopes)

    async def create(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        name: str,
        scopes: list[str],
        bound_scope: Scope | None = None,
        expires_in_days: int | None = 365,
        ctx: RequestContext = NO_CONTEXT,
    ) -> tuple[ApiToken, str]:
        """Create a token for the caller. Returns the row and the secret, which is shown once.
        A token can only ever do what its owner can do (checked on every use), and it can be
        limited to a few scopes and to one workspace or project."""
        forbid_impersonated(principal)
        q, cfg = self.q, self.q.config
        if principal.kind != "user":
            raise Forbidden("tokens_cannot_create_tokens")
        if principal.restricted:
            raise Forbidden("mfa_enrollment_required")
        name = name.strip()
        if not name or len(name) > MAX_NAME:
            raise AuthError("invalid_name", status=422)
        longest = cfg.api_token_max_days or 3650
        if expires_in_days is None:
            if cfg.api_token_max_days is not None:  # a token must end; an operator may allow more
                raise AuthError("invalid_expiry", status=422)
        elif not 0 < expires_in_days <= min(longest, 3650):
            raise AuthError("invalid_expiry", status=422)
        granted = self._validate_scopes(scopes)
        now = q.clock()
        prefix = new_opaque_token(6)[:_PREFIX_LEN].replace("_", "x").replace("-", "y")
        secret = new_opaque_token(32)
        token = f"{cfg.api_token_prefix}_{prefix}_{secret}"
        row = ApiToken(
            user_id=principal.user_id,
            name=name,
            prefix=prefix,
            token_hash=hash_token(secret),
            scopes=sorted(granted),
            bound_scope_type=bound_scope.type if bound_scope else "",
            bound_scope_id=bound_scope.id if bound_scope else "",
            expires_at=None if expires_in_days is None else now + timedelta(days=expires_in_days),
            created_at=now,
        )
        session.add(row)
        await session.flush()
        q.audit.write(
            session,
            Events.API_TOKEN_CREATED,
            actor=Actor.of(principal),
            ctx=ctx,
            target_type="api_token",
            target_id=str(row.id),
            details={"name": name, "scopes": sorted(granted), "bound": bool(bound_scope)},
        )
        await session.commit()
        return row, token

    async def authenticate(
        self, session: AsyncSession, value: str, *, ctx: RequestContext = NO_CONTEXT
    ) -> Principal:
        """Turn a token into a Principal, or raise InvalidToken. Every failure looks the same, and
        repeated failures from one address are throttled."""
        q, cfg = self.q, self.q.config
        now = q.clock()
        key = "apitoken:" + q.keyed.hash(ctx.ip_key)
        # SEC-124: the lock throttles failures only. A token that checks out still works from a
        # locked address (one bad guess on a shared address, an office or a proxy, must not
        # reject the valid tokens of everyone behind it); a wrong one is refused as ever and keeps
        # the lock going. Checking costs one indexed lookup and no password hash.
        locked = await q.stores.throttle.check(session, key, now) is not None
        parsed = self._parse(value)
        row = None
        if parsed is not None:
            row = (
                await session.execute(select(ApiToken).where(ApiToken.prefix == parsed[0]))
            ).scalar_one_or_none()
        candidate = hash_token(parsed[1]) if parsed else hash_token("x")
        stored = row.token_hash if row is not None else hash_token("y")
        matched = hmac.compare_digest(candidate, stored) and row is not None
        user = await session.get(User, row.user_id) if matched and row is not None else None
        usable = (
            matched
            and row is not None
            and row.revoked_at is None
            and (row.expires_at is None or row.expires_at > now)
            and user is not None
            and user.status == "active"
        )
        if not usable or row is None or user is None:
            if not locked:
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
        if await q.stores.ephemeral.claim(
            session, f"tokentouch:{row.id.hex}", ttl=cfg.last_seen_interval, now=now
        ):
            row.last_used_at = now
            await session.commit()
        bound = (row.bound_scope_type, row.bound_scope_id) if row.bound_scope_type else None
        return Principal(
            kind="token",
            user_id=user.id,
            email=user.email,
            is_admin=user.is_admin and user.realm_id == INSTANCE_REALM_ID,
            realm_id=user.realm_id,
            display_name=user.display_name,
            token_id=row.id,
            scopes=frozenset(row.scopes),
            bound_scope=bound,
            restricted=await q.accounts.mfa_enrollment_required(session, user),
        )

    async def list(
        self, session: AsyncSession, user_id: uuid.UUID, *, include_inactive: bool = False
    ) -> list[ApiToken]:
        stmt = (
            select(ApiToken)
            .where(ApiToken.user_id == user_id)
            .order_by(ApiToken.created_at.desc(), ApiToken.id)
        )
        if not include_inactive:
            now = self.q.clock()
            stmt = stmt.where(
                ApiToken.revoked_at.is_(None),
                (ApiToken.expires_at.is_(None)) | (ApiToken.expires_at > now),
            )
        return list((await session.execute(stmt)).scalars().all())

    async def revoke_all_for_user(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        reason: str,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        commit: bool = True,
    ) -> int:
        """Revoke every active token a person owns (a compromised account must not keep working
        through its tokens). Returns how many were revoked."""
        rows = (
            (
                await session.execute(
                    select(ApiToken)
                    .where(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None))
                    .with_for_update()
                )
            )
            .scalars()
            .all()
        )
        now = self.q.clock()
        for row in rows:
            row.revoked_at = now
            self.q.audit.write(
                session,
                Events.API_TOKEN_REVOKED,
                actor=actor,
                ctx=ctx,
                target_type="api_token",
                target_id=str(row.id),
                details={"owner": str(user_id), "reason": reason},
            )
        if commit:
            await session.commit()
        return len(rows)

    @staticmethod
    async def _same_realm(session: AsyncSession, owner_id: uuid.UUID, by: Principal) -> bool:
        owner = await session.get(User, owner_id)
        return owner is not None and owner.realm_id == by.realm_id

    async def revoke(
        self,
        session: AsyncSession,
        by: Principal,
        token_id: uuid.UUID,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Revoke a token: its owner may, and so may anyone holding `qauth.apitoken.manage`.
        Someone else's token looks like not-found to everybody else."""
        forbid_impersonated(by)
        row = await session.get(ApiToken, token_id, with_for_update=True)
        allowed = row is not None and (
            row.user_id == by.user_id
            or (
                await self.q.rbac.can(session, by, "qauth.apitoken.manage")
                and await self._same_realm(session, row.user_id, by)
            )
        )
        if row is None or not allowed:
            raise NotFound("token_not_found")
        if row.revoked_at is None:
            row.revoked_at = self.q.clock()
            self.q.audit.write(
                session,
                Events.API_TOKEN_REVOKED,
                actor=Actor.of(by),
                ctx=ctx,
                target_type="api_token",
                target_id=str(row.id),
                details={"owner": str(row.user_id)},
            )
        await session.commit()
