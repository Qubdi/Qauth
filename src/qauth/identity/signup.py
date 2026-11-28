# SPDX-License-Identifier: Apache-2.0
"""Who may create an account, chosen at runtime by an administrator.

    invite_only  an invitation is needed (the default)
    open         anyone may sign up with their email and a password
    closed       nobody signs up; administrators create the accounts

`QauthConfig.signup_mode` is only the starting point. Once an administrator saves a choice it is
kept in the database and wins. Invitations keep working in `invite_only` and `open`.

Open sign-up grants no role: QAuth only says who a person is, and an app keeps its own roles. The
first administrator is always created locally.
"""

from __future__ import annotations

import logging
import uuid
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import AuthError, Conflict, Forbidden
from ..federation.domains import clean_domain
from ..models import (
    INSTANCE_REALM_ID,
    InstanceSetting,
    OidcClient,
    ProjectMember,
    User,
)
from .accounts import normalize_email

if TYPE_CHECKING:
    from ..app import Qauth

log = logging.getLogger(__name__)

MODES = ("invite_only", "open", "closed")
POOL_MODES = ("invite_only", "open")  # a group or app: nobody is shut out of invitations
KEY = "signup"
NOTICES_PER_ADDRESS = 3  # "someone tried to register you" mails an hour to one owner (SEC-302)
POOL_KEY = "signup:"  # InstanceSetting key prefix: the sign-up choice of one pool


class SignupService:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def settings(self, session: AsyncSession) -> dict[str, Any]:
        row = await session.get(InstanceSetting, KEY)
        saved = dict(row.value) if row is not None else {}
        mode = saved.get("mode")
        return {
            "mode": mode if mode in MODES else self.q.config.signup_mode,
            "domains": [str(d) for d in saved.get("domains", [])],
            "require_verified": bool(saved.get("require_verified", False)),
        }

    async def mode(self, session: AsyncSession) -> str:
        return (await self.settings(session))["mode"]

    # ---- a group's or app's own people ----

    async def pool_settings(self, session: AsyncSession, realm_id: uuid.UUID) -> dict[str, Any]:
        """Who may join one pool without an invitation: nobody (the default), or anyone whose
        email address is from the listed domains (any, if the list is empty)."""
        row = await session.get(InstanceSetting, f"{POOL_KEY}{realm_id}")
        saved = dict(row.value) if row is not None else {}
        return {
            "mode": saved.get("mode") if saved.get("mode") in POOL_MODES else "invite_only",
            "domains": [str(d) for d in saved.get("domains", [])],
        }

    async def update_pool(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        client_id: str,
        *,
        mode: str,
        domains: list[str] | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        if mode not in POOL_MODES:
            raise AuthError("invalid_signup_settings", status=422, reason="unknown mode")
        clean = self._domains(domains or [])
        if mode == "open":
            # an address is only worth anything once its owner has proved it: without working
            # email nobody could, so a company-domain rule would let anyone claim any address
            if not await self.q.email.enabled(session, project=client_id):
                raise Conflict("email_not_set_up")
            if not await self.q.sso.password_login_enabled(session, realm_id):
                raise Conflict("password_login_disabled")  # sign-up makes a password account
        value = {"mode": mode, "domains": clean}
        row = await session.get(InstanceSetting, f"{POOL_KEY}{realm_id}")
        if row is None:
            session.add(InstanceSetting(key=f"{POOL_KEY}{realm_id}", value=value))
        else:
            row.value = value
        await self.q.domains.track(session, realm_id, clean)  # each gets a value to publish in DNS
        self.q.audit.write(
            session,
            Events.SIGNUP_SETTINGS,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            target_type="signup",
            details=value,
        )
        await session.commit()
        return await self.pool_settings(session, realm_id)

    async def register_pool(
        self,
        session: AsyncSession,
        *,
        client_id: str,
        email: str,
        password: str,
        display_name: str = "",
        ctx: RequestContext = NO_CONTEXT,
    ) -> User:
        """Create an account in an app's pool without an invitation, when its administrators opened
        sign-up. The account can do nothing until its address is verified: then the person becomes
        a member of the pool's apps."""
        q = self.q
        realm_id = await q.realms.of_client(session, client_id)
        if realm_id is None or realm_id == INSTANCE_REALM_ID:
            raise Forbidden("signup_disabled")
        cfg = await self.pool_settings(session, realm_id)
        if cfg["mode"] != "open" or not await q.sso.password_login_enabled(session, realm_id):
            raise Forbidden("signup_disabled")
        await q.accounts._rate_limit_redemptions(session, ctx)
        email = normalize_email(email)
        # a listed domain counts only once its owner has proved it (see domains.py)
        allowed = await q.domains.effective(session, realm_id, cfg["domains"])
        if allowed is not None and email.rpartition("@")[2] not in allowed:
            raise Forbidden("email_domain_not_allowed")
        rules = await q.realms.password_rules(session, realm_id)
        await q.check_password(password, email, policy=rules.policy)
        user = await q.accounts._new_user(email, password, display_name, is_admin=False)
        user.realm_id = realm_id
        user.self_registered = True
        session.add(user)
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()
            if not await q.email.enabled(session, project=client_id):
                raise Conflict("email_taken") from None
            return await self._already_registered(session, user, ctx, realm_id, client_id)
        q.audit.write(
            session,
            Events.REGISTERED,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"source": "open", "client_id": client_id},
        )
        await q.app_events.enqueue(
            session,
            user,
            "user.created",
            email=user.email,
            **({"name": display_name} if display_name else {}),
        )
        await session.commit()
        await q.recovery.send_verification(session, user)
        return user

    async def _grant_pool_access(self, session: AsyncSession, user: User) -> None:
        """Once a self-registered person's address is verified: make them a member of every app in
        their pool (single sign-on and the other settings of a group are the group's, so joining
        the group is joining its apps). They get no role: an app decides that itself."""
        if not user.self_registered:
            return
        cfg = await self.pool_settings(session, user.realm_id)
        if cfg["mode"] != "open":
            return
        await self.join_pool_apps(session, user)

    async def join_pool_apps(self, session: AsyncSession, user: User) -> None:
        """Make the person a member of every app in their pool (no role). The caller commits."""
        q = self.q
        apps = (
            (
                await session.execute(
                    select(OidcClient.client_id).where(OidcClient.realm_id == user.realm_id)
                )
            )
            .scalars()
            .all()
        )
        now = q.clock()
        member_of = set(
            (
                await session.execute(
                    select(ProjectMember.client_id).where(ProjectMember.user_id == user.id)
                )
            ).scalars()
        )
        dialect = session.get_bind().dialect.name
        insert = pg_insert if dialect == "postgresql" else sqlite_insert
        for client_id in apps:
            if client_id not in member_of:
                # two verifications racing (an administrator's and the emailed link) must not
                # collide on the primary key (DB-300)
                await session.execute(
                    insert(ProjectMember)
                    .values(user_id=user.id, client_id=client_id, is_admin=False, created_at=now)
                    .on_conflict_do_nothing()
                )

    @staticmethod
    def _domains(values: list[str]) -> list[str]:
        out: set[str] = set()
        for value in values:
            if not value.strip().removeprefix("@").rstrip("."):
                continue
            try:
                out.add(clean_domain(value))  # SRV-373: no trailing dot, so it can verify
            except AuthError:
                raise AuthError(
                    "invalid_signup_settings", status=422, reason="bad domain"
                ) from None
        return sorted(out)

    async def update(
        self,
        session: AsyncSession,
        *,
        mode: str,
        domains: list[str] | None = None,
        require_verified: bool = False,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        if mode not in MODES:
            raise AuthError("invalid_signup_settings", status=422, reason="unknown mode")
        clean = self._domains(domains or [])
        if require_verified and not await self.q.email.enabled(session):
            raise Conflict("email_not_set_up")  # nobody could ever verify
        value = {"mode": mode, "domains": clean, "require_verified": require_verified}
        row = await session.get(InstanceSetting, KEY)
        if row is None:
            session.add(InstanceSetting(key=KEY, value=value))
        else:
            row.value = value
        self.q.audit.write(
            session,
            Events.SIGNUP_SETTINGS,
            actor=actor,
            ctx=ctx,
            target_type="signup",
            details=value,
        )
        await session.commit()
        return await self.settings(session)

    async def _already_registered(
        self,
        session: AsyncSession,
        attempt: User,
        ctx: RequestContext,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        project: str | None = None,
    ) -> User:
        """Sign-up for an address that has an account, when email works: the caller gets the same
        answer as for a new account (so the form cannot be used to look up who is registered),
        and the owner of the address is told. The returned user is not stored."""
        owner = await self.q.accounts.get_by_email(session, attempt.email, realm_id)
        if owner is not None:
            # SEC-302: only a few notices an hour to one owner, whoever asks, so a stranger cannot
            # fill their inbox (the caller still gets the same answer)
            who = owner.email if realm_id == INSTANCE_REALM_ID else f"{realm_id}:{owner.email}"
            noticed = await self.q.stores.throttle.hit(
                session, "signup-notice:" + self.q.keyed.hash(who), window=3600, now=self.q.clock()
            )
            if noticed <= NOTICES_PER_ADDRESS:
                self._notify_owner(session, owner, realm_id, project)
            self.q.audit.write(
                session,
                Events.REGISTERED,
                outcome="failure",
                ctx=ctx,
                identifier=attempt.email,
                details={"source": "open", "reason": "email_taken"},
                realm_id=realm_id,
            )
            await session.commit()
        attempt.email_verified = False
        attempt.mfa_enabled = False
        return attempt

    def _notify_owner(
        self, session: AsyncSession, owner: User, realm_id: uuid.UUID, project: str | None
    ) -> None:
        self.q.email.queue(
            session,
            owner.email,
            "Someone tried to register your email address",
            "Someone asked to create a QAuth account with this address, which already has "
            "one. Nothing changed. If it was you, sign in or use 'Forgot your password'; "
            "otherwise you can ignore this message.",
            project=project,
            realm_id=realm_id,
        )

    async def register(
        self,
        session: AsyncSession,
        *,
        email: str,
        password: str,
        display_name: str = "",
        ctx: RequestContext = NO_CONTEXT,
    ) -> User:
        """Create an account without an invitation. Only when an administrator allowed it. When
        the address already has an account: `Conflict("email_taken")` if email is not set up,
        otherwise the usual answer (a user object that is not stored) and a notice to the owner."""
        q = self.q
        cfg = await self.settings(session)
        if cfg["mode"] != "open":
            raise Forbidden("signup_disabled")
        await q.accounts._rate_limit_redemptions(session, ctx)
        email = normalize_email(email)
        if cfg["domains"] and email.rpartition("@")[2] not in cfg["domains"]:
            raise Forbidden("email_domain_not_allowed")
        rules = await q.realms.password_rules(session)
        await q.check_password(password, email, policy=rules.policy)
        user = await q.accounts._new_user(email, password, display_name, is_admin=False)
        user.self_registered = True
        session.add(user)
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()
            if not await q.email.enabled(session):
                raise Conflict("email_taken") from None
            return await self._already_registered(session, user, ctx)
        q.audit.write(
            session,
            Events.REGISTERED,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"source": "open"},
        )
        await session.commit()
        await q.recovery.send_verification(session, user)
        return user

    async def grant_pending_access(self, session: AsyncSession, user: User) -> None:
        """Once a self-registered person of a group or app has proved their address: make them a
        member of its apps. The caller commits. Nothing happens for QAuth's own people, for
        accounts that did not come from open sign-up, or when sign-up is no longer open."""
        if user.self_registered and user.realm_id != INSTANCE_REALM_ID:
            await self._grant_pool_access(session, user)
