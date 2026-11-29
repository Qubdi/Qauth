# SPDX-License-Identifier: Apache-2.0
"""Login, sessions, refresh-token rotation and immediate revocation."""

from __future__ import annotations

import asyncio
import uuid
import weakref
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import events
from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import InvalidToken, NotFound
from ..models import INSTANCE_REALM_ID, AuthSession, RefreshToken, User
from ..principal import Principal
from ..security.assurance import level_for
from ..stores.base import CachedSession
from ..tokens import hash_token, new_opaque_token
from .impersonation import forbid_impersonated

if TYPE_CHECKING:
    from ..app import Qauth
from .sessions_common import (  # noqa: F401  (the names this module has always offered)
    REFRESH_PREFIX,
    LoginResult,
    TokenPair,
    _user_actor,
)
from .sessions_login import LoginMixin


class Sessions(LoginMixin):
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()

    # ---- creating sessions ----

    async def start_session(
        self,
        session: AsyncSession,
        user: User,
        ctx: RequestContext,
        *,
        method: str,
        idp_sid: str | None = None,
    ) -> TokenPair:
        """Create a session and its first tokens. Called after the password (and MFA) succeeded.
        The caller commits."""
        q, cfg = self.q, self.q.config
        now = q.clock()
        if cfg.max_sessions is not None:
            # SRV-047: lock the person's row so two simultaneous sign-ins count one after the
            # other and the cap holds (the lock lasts until the caller commits). The default stays
            # unlimited: changing it would sign people out on upgrade.
            await session.execute(select(User.id).where(User.id == user.id).with_for_update())
            active = (
                (
                    await session.execute(
                        select(AuthSession)
                        .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
                        .order_by(AuthSession.created_at)
                    )
                )
                .scalars()
                .all()
            )
            excess = len(active) - (cfg.max_sessions - 1)
            if excess > 0:
                # no commit here: the caller commits this together with the new session. The
                # cache is told now; revoking an old session early is the safe direction.
                live = await self._mark_revoked(
                    session, [s.id for s in active[:excess]], "max_sessions", ctx, NO_ACTOR
                )
                await self.notify_revoked(live, user.id, "max_sessions")
        sess = AuthSession(
            user_id=user.id,
            sv=user.session_version,
            created_at=now,
            last_seen_at=now,
            user_agent=ctx.user_agent[:400],
            ip=ctx.ip[:64],
            idp_sid=idp_sid,
            auth_method=method[:64],
            aal=level_for(method),
        )
        session.add(sess)
        await session.flush()
        pair = await self._issue(session, user, sess)
        q.audit.write(
            session,
            Events.SIGN_IN,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="session",
            target_id=str(sess.id),
            details={"method": method},
        )
        return pair

    async def _issue(self, session: AsyncSession, user: User, sess: AuthSession) -> TokenPair:
        q, cfg = self.q, self.q.config
        now = q.clock()
        ring = await q.keys.ring(session, user.realm_id)
        access = q.keys.issue(
            ring,
            sub=str(user.id),
            typ="access",
            ttl=cfg.access_ttl,
            claims={"sid": str(sess.id), "sv": sess.sv},
        )
        refresh = REFRESH_PREFIX + new_opaque_token()
        session.add(
            RefreshToken(
                session_id=sess.id,
                token_hash=hash_token(refresh),
                expires_at=now + timedelta(seconds=cfg.refresh_ttl),
            )
        )
        await session.flush()
        return TokenPair(access, refresh, cfg.access_ttl, sess.id)

    # ---- refresh ----

    async def refresh(
        self, session: AsyncSession, refresh_token: str, *, ctx: RequestContext = NO_CONTEXT
    ) -> TokenPair:
        """Rotate a refresh token. A token used again after the grace window means it was copied,
        so the whole session is revoked."""
        q, cfg = self.q, self.q.config
        now = q.clock()
        rt = (
            await session.execute(
                select(RefreshToken)
                .where(RefreshToken.token_hash == hash_token(refresh_token))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if rt is None:
            raise InvalidToken()
        sess = await session.get(AuthSession, rt.session_id, with_for_update=True)
        user = await session.get(User, sess.user_id) if sess else None
        if sess is None or user is None or sess.revoked_at is not None:
            raise InvalidToken()
        if rt.expires_at <= now:
            raise InvalidToken()
        problem = self._session_problem(sess, user, now)
        if problem is not None:
            await self._revoke(session, [sess.id], user.id, problem, ctx)
            raise InvalidToken()

        if rt.used_at is not None:
            within = now - rt.used_at <= timedelta(seconds=cfg.refresh_grace)
            if not within or rt.replays >= cfg.refresh_grace_max_replays:
                q.audit.write(
                    session,
                    Events.REFRESH_REUSE,
                    outcome="failure",
                    actor=_user_actor(user),
                    ctx=ctx,
                    target_type="session",
                    target_id=str(sess.id),
                )
                await self._revoke(session, [sess.id], user.id, "refresh_reuse", ctx)
                raise InvalidToken()
            rt.replays += 1  # a tab restored with the old cookie: hand out a successor
            # The earlier successor must not stay a second, unwatched chain: mark it used, so it
            # still works inside the grace window but is caught by reuse detection afterwards.
            await session.execute(
                update(RefreshToken)
                .where(RefreshToken.session_id == sess.id, RefreshToken.used_at.is_(None))
                .values(used_at=now)
            )
        else:
            rt.used_at = now
        sess.last_seen_at = now
        pair = await self._issue(session, user, sess)
        await self._forget_old_tokens(session, sess.id, now)
        await session.commit()
        return pair

    async def _forget_old_tokens(
        self, session: AsyncSession, sid: uuid.UUID, now: datetime
    ) -> None:
        """SEC-227: used tokens stay (up to `refresh_used_history` of them) so that a copy replayed
        after any length of time is still reuse, not just an unknown token."""
        from sqlalchemy import delete

        stale = (
            select(RefreshToken.id)
            .where(RefreshToken.session_id == sid, RefreshToken.used_at.is_not(None))
            .order_by(RefreshToken.used_at.desc(), RefreshToken.id.desc())
            .offset(self.q.config.refresh_used_history)
        )
        await session.execute(delete(RefreshToken).where(RefreshToken.id.in_(stale)))

    def _session_problem(self, sess: AuthSession, user: User, now: datetime) -> str | None:
        cfg = self.q.config
        if sess.expires_at is not None and now >= sess.expires_at:
            return "expired"
        if user.status != "active":
            return "user_disabled"
        if sess.sv != user.session_version:
            return "session_version"
        if now - sess.last_seen_at > timedelta(seconds=cfg.idle_timeout):
            return "idle"
        if cfg.session_max_age is not None and now - sess.created_at > timedelta(
            seconds=cfg.session_max_age
        ):
            return "max_age"  # refreshing slides the idle window, never this one
        return None

    # ---- authenticating requests ----

    async def authenticate(self, session: AsyncSession, access_token: str) -> Principal:
        """Verify an access token and check, in the database, that its session is still alive.
        Raises InvalidToken (`invalid_token` or `token_expired`)."""
        q, cfg = self.q, self.q.config
        claims = await q.keys.verify(session, access_token, typ="access")
        try:
            sid, uid = uuid.UUID(claims["sid"]), uuid.UUID(claims["sub"])
            sv = int(claims["sv"])
        except (KeyError, ValueError, TypeError):
            raise InvalidToken() from None
        cached = await q.stores.revocation.get(sid)
        if cached is not None and not cached.active:
            raise InvalidToken()  # revoked: no database round trip needed
        row = (
            await session.execute(
                select(AuthSession, User)
                .join(User, User.id == AuthSession.user_id)
                .where(AuthSession.id == sid)
            )
        ).first()
        if row is None:
            raise InvalidToken()
        sess, user = row
        now = q.clock()
        if sess.revoked_at is not None or sess.user_id != uid or sess.sv != sv:
            raise InvalidToken()
        problem = self._session_problem(sess, user, now)
        if problem is not None:
            await self._revoke(session, [sess.id], user.id, problem, NO_CONTEXT)
            raise InvalidToken()
        if sess.impersonator_id is not None and not await self._impersonator_active(
            session, sess.impersonator_id, now
        ):
            # the admin was disabled, demoted or signed out everywhere since this support
            # session began: it must not outlive their authority
            await self._revoke(session, [sess.id], user.id, "impersonator_inactive", NO_CONTEXT)
            raise InvalidToken()
        await q.stores.revocation.put(sid, CachedSession(user.id, sv, True), cfg.access_ttl)
        if await q.stores.ephemeral.claim(
            session, f"touch:{sid.hex}", ttl=cfg.last_seen_interval, now=now
        ):
            sess.last_seen_at = now
            await session.commit()
        return await self.principal_for(session, user, sess)

    async def _impersonator_active(
        self, session: AsyncSession, admin_id: uuid.UUID, now: datetime
    ) -> bool:
        """The admin behind a support session is still an active admin with a live session of
        their own."""
        admin = await session.get(User, admin_id)
        if (
            admin is None
            or admin.status != "active"
            or not admin.is_admin
            or admin.realm_id != INSTANCE_REALM_ID
        ):
            return False
        live = await session.execute(
            select(AuthSession.id)
            .where(
                AuthSession.user_id == admin.id,
                AuthSession.sv == admin.session_version,
                AuthSession.revoked_at.is_(None),
                AuthSession.impersonator_id.is_(None),
                (AuthSession.expires_at.is_(None)) | (AuthSession.expires_at > now),
            )
            .limit(1)
        )
        return live.first() is not None

    async def principal_for(
        self, session: AsyncSession, user: User, sess: AuthSession | None
    ) -> Principal:
        restricted = await self.q.accounts.mfa_enrollment_required(session, user)
        return Principal(
            kind="user",
            user_id=user.id,
            email=user.email,
            is_admin=user.is_admin and user.realm_id == INSTANCE_REALM_ID,
            realm_id=user.realm_id,
            display_name=user.display_name,
            session_id=sess.id if sess else None,
            step_up_at=sess.step_up_at if sess else None,
            impersonator_id=sess.impersonator_id if sess else None,
            mfa_enabled=user.mfa_enabled,
            must_change_password=user.must_change_password,
            aal=sess.aal if sess else 1,
            restricted=restricted,
        )

    # ---- revoking ----

    async def _mark_revoked(
        self,
        session: AsyncSession,
        sids: list[uuid.UUID],
        reason: str,
        ctx: RequestContext,
        actor: Actor,
    ) -> list[uuid.UUID]:
        """Mark the sessions that are still active as revoked and write audit rows. No commit."""
        if not sids:
            return []
        # the guard in the UPDATE itself means a concurrent revoke is audited by one side only
        live = (
            (
                await session.execute(
                    update(AuthSession)
                    .where(AuthSession.id.in_(sids), AuthSession.revoked_at.is_(None))
                    .values(revoked_at=self.q.clock(), revoke_reason=reason)
                    .returning(AuthSession.id)
                )
            )
            .scalars()
            .all()
        )
        if live:
            for sid in live:
                self.q.audit.write(
                    session,
                    Events.SESSION_REVOKED,
                    actor=actor,
                    ctx=ctx,
                    target_type="session",
                    target_id=str(sid),
                    details={"reason": reason},
                )
        return list(live)

    async def notify_revoked(self, sids: list[uuid.UUID], user_id: uuid.UUID, reason: str) -> None:
        """After the commit: tell the cache and the product. Call it once the revocation is saved."""
        if not sids:
            return
        await self.q.stores.revocation.revoke(sids, self.q.config.access_ttl + 60)
        await self.q.events.emit(
            events.SESSION_REVOKED, session_ids=sids, user_id=user_id, reason=reason
        )

    async def _revoke(
        self,
        session: AsyncSession,
        sids: list[uuid.UUID],
        user_id: uuid.UUID,
        reason: str,
        ctx: RequestContext,
        actor: Actor = NO_ACTOR,
    ) -> list[uuid.UUID]:
        live = await self._mark_revoked(session, sids, reason, ctx, actor)
        await session.commit()
        await self.notify_revoked(live, user_id, reason)
        return live

    async def revoke_user_sessions(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        reason: str,
        *,
        keep: uuid.UUID | None = None,
        ctx: RequestContext = NO_CONTEXT,
        actor: Actor = NO_ACTOR,
        commit: bool = True,
    ) -> list[uuid.UUID]:
        """Revoke all of a user's sessions (except `keep`). Without `keep` the user's session
        version is also raised, so even a token whose row is somehow missed stops working.
        With `commit=False` the caller commits in its own transaction and then calls
        `notify_revoked` with the returned ids."""
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if keep is None:
            user.session_version += 1
        ids = (
            (
                await session.execute(
                    select(AuthSession.id).where(
                        AuthSession.user_id == user_id,
                        AuthSession.revoked_at.is_(None),
                        AuthSession.id != (keep or uuid.UUID(int=0)),
                    )
                )
            )
            .scalars()
            .all()
        )
        if not commit:
            return await self._mark_revoked(session, list(ids), reason, ctx, actor)
        return await self._revoke(session, list(ids), user_id, reason, ctx, actor)

    async def logout(
        self, session: AsyncSession, principal: Principal, *, ctx: RequestContext = NO_CONTEXT
    ) -> None:
        if principal.session_id is not None:
            await self._revoke(
                session,
                [principal.session_id],
                principal.user_id,
                "logout",
                ctx,
                Actor.of(principal),
            )

    async def peek_refresh(
        self, session: AsyncSession, refresh_token: str
    ) -> tuple[User, AuthSession] | None:
        """Who is signed in behind this refresh token, without using it up (nothing rotates or is
        written). None unless the session is alive: not revoked, not expired, not idle, user active."""
        rt = (
            await session.execute(
                select(RefreshToken).where(RefreshToken.token_hash == hash_token(refresh_token))
            )
        ).scalar_one_or_none()
        if rt is None or rt.expires_at <= self.q.clock():
            return None
        # SEC-360: a token that was already rotated and is past the grace window is a copy; it signs
        # nobody in (the browser's current cookie is the successor)
        if rt.used_at is not None and self.q.clock() - rt.used_at > timedelta(
            seconds=self.q.config.refresh_grace
        ):
            return None
        sess = await session.get(AuthSession, rt.session_id)
        user = await session.get(User, sess.user_id) if sess else None
        if sess is None or user is None or sess.revoked_at is not None:
            return None
        if self._session_problem(sess, user, self.q.clock()) is not None:
            return None
        return user, sess

    async def logout_by_refresh_token(
        self, session: AsyncSession, refresh_token: str, *, ctx: RequestContext = NO_CONTEXT
    ) -> bool:
        """Sign out the session a refresh token belongs to (browser logout, which has only the
        cookie). Returns False when the token is unknown; never reveals more than that."""
        rt = (
            await session.execute(
                select(RefreshToken).where(RefreshToken.token_hash == hash_token(refresh_token))
            )
        ).scalar_one_or_none()
        sess = await session.get(AuthSession, rt.session_id) if rt else None
        if sess is None:
            return False
        user = await session.get(User, sess.user_id)
        actor = _user_actor(user) if user else NO_ACTOR
        await self._revoke(session, [sess.id], sess.user_id, "logout", ctx, actor)
        return True

    async def logout_all(
        self, session: AsyncSession, principal: Principal, *, ctx: RequestContext = NO_CONTEXT
    ) -> None:
        forbid_impersonated(principal)
        await self.revoke_user_sessions(
            session,
            principal.user_id,
            "logout_all",
            ctx=ctx,
            actor=Actor.of(principal),
        )

    async def list_sessions(self, session: AsyncSession, user_id: uuid.UUID) -> list[AuthSession]:
        now = self.q.clock()
        rows = await session.execute(
            select(AuthSession)
            .where(
                AuthSession.user_id == user_id,
                AuthSession.revoked_at.is_(None),
                or_(AuthSession.expires_at.is_(None), AuthSession.expires_at > now),
                AuthSession.last_seen_at > now - timedelta(seconds=self.q.config.idle_timeout),
            )
            .order_by(AuthSession.created_at.desc())
            .limit(200)
        )
        return list(rows.scalars().all())

    async def revoke_session(
        self,
        session: AsyncSession,
        principal: Principal,
        session_id: uuid.UUID,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Sign out one of the caller's own devices. Someone else's session looks like not-found."""
        forbid_impersonated(principal)
        sess = await session.get(AuthSession, session_id)
        if sess is None or sess.user_id != principal.user_id:
            raise NotFound("session_not_found")
        await self._revoke(
            session,
            [sess.id],
            principal.user_id,
            "revoked_by_user",
            ctx,
            Actor.of(principal),
        )
