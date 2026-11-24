# SPDX-License-Identifier: Apache-2.0
"""Who may create an account, chosen at runtime by an administrator.

    invite_only  an invitation is needed (the default)
    open         anyone may sign up with their email and a password
    closed       nobody signs up; administrators create the accounts

`QauthConfig.signup_mode` is only the starting point. Once an administrator saves a choice it is
kept in the database and wins. Invitations keep working in `invite_only` and `open`.

Open sign-up never grants more than a plain role: the role given to new people may not hold any
administration permission, and the first administrator is always created locally.
"""

from __future__ import annotations

import logging
import uuid
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from . import events
from .accounts import normalize_email
from .audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from .audit import realm_of as _realm_of
from .config import RequestContext
from .errors import AuthError, Conflict, Forbidden
from .models import (
    INSTANCE_REALM_ID,
    InstanceSetting,
    OidcClient,
    ProjectMember,
    RoleAssignment,
    User,
)

if TYPE_CHECKING:
    from .app import Qauth

log = logging.getLogger(__name__)

MODES = ("invite_only", "open", "closed")
POOL_MODES = ("invite_only", "open")  # a group or app: nobody is shut out of invitations
KEY = "signup"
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
            "role": saved.get("role") or None,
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
            "role": saved.get("role") or None,
            "domains": [str(d) for d in saved.get("domains", [])],
        }

    async def update_pool(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        client_id: str,
        *,
        mode: str,
        role: str | None = None,
        domains: list[str] | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        if mode not in POOL_MODES:
            raise AuthError("invalid_signup_settings", status=422, reason="unknown mode")
        self._check_role(role)
        clean = self._domains(domains or [])
        if mode == "open":
            # an address is only worth anything once its owner has proved it: without working
            # email nobody could, so a company-domain rule would let anyone claim any address
            if not await self.q.email.enabled(session, project=client_id):
                raise Conflict("email_not_set_up")
            if not await self.q.sso.password_login_enabled(session, realm_id):
                raise Conflict("password_login_disabled")  # sign-up makes a password account
        value = {"mode": mode, "role": role, "domains": clean}
        row = await session.get(InstanceSetting, f"{POOL_KEY}{realm_id}")
        if row is None:
            session.add(InstanceSetting(key=f"{POOL_KEY}{realm_id}", value=value))
        else:
            row.value = value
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
        a member of the pool's apps (with the sign-up role, if one is set)."""
        q = self.q
        realm_id = await q.realms.of_client(session, client_id)
        if realm_id is None or realm_id == INSTANCE_REALM_ID:
            raise Forbidden("signup_disabled")
        cfg = await self.pool_settings(session, realm_id)
        if cfg["mode"] != "open" or not await q.sso.password_login_enabled(session, realm_id):
            raise Forbidden("signup_disabled")
        await q.accounts._rate_limit_redemptions(session, ctx)
        email = normalize_email(email)
        if cfg["domains"] and email.rpartition("@")[2] not in cfg["domains"]:
            raise Forbidden("email_domain_not_allowed")
        rules = await q.realms.password_rules(session, realm_id)
        await q.check_password(password, email, policy=rules.policy)
        user = q.accounts._new_user(email, password, display_name, is_admin=False)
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
            session, user, "user.created", email=user.email, **({"name": display_name} if display_name else {})
        )
        await session.commit()
        await q.recovery.send_verification(session, user)
        return user

    async def _grant_pool_access(self, session: AsyncSession, user: User) -> str | None:
        """Once a self-registered person's address is verified: make them a member of every app in
        their pool and give them the sign-up role in each (single sign-on and the other settings of
        a group are the group's, so joining the group is joining its apps)."""
        q = self.q
        if not user.self_registered:
            return None
        cfg = await self.pool_settings(session, user.realm_id)
        if cfg["mode"] != "open":
            return None
        role: str | None = cfg["role"]
        if role is not None:
            try:
                self._check_role(role)
            except AuthError:
                log.warning("sign-up role %r is no longer allowed; account made without it", role)
                role = None
        apps = (
            (await session.execute(select(OidcClient.client_id).where(OidcClient.realm_id == user.realm_id)))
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
        held = set(
            (
                await session.execute(
                    select(RoleAssignment.scope_id).where(
                        RoleAssignment.user_id == user.id,
                        RoleAssignment.role == (role or ""),
                        RoleAssignment.scope_type == "project",
                    )
                )
            ).scalars()
        )
        if role is not None:
            await q.rbac.sync_roles(session)
            q.accounts.start_mfa_grace(user, role)
        given: list[str] = []
        for client_id in apps:
            if client_id not in member_of:
                session.add(ProjectMember(user_id=user.id, client_id=client_id, created_at=now))
            if role is not None and client_id not in held:
                session.add(
                    RoleAssignment(
                        user_id=user.id, role=role, scope_type="project", scope_id=client_id
                    )
                )
                given.append(client_id)
        user._announce_scopes = given  # type: ignore[attr-defined]  # for announce_role, after the commit
        return role

    def _administers(self, role: str) -> bool:
        return any(p == "*" or p.startswith("qauth.") for p in self.q.registry.role_patterns(role))

    def assignable_roles(self) -> list[str]:
        """Roles that may be given to people who sign themselves up: none that administer."""
        return [r for r in self.q.registry.roles() if not self._administers(r)]

    def _check_role(self, role: str | None) -> None:
        if role is None:
            return
        if not self.q.registry.has_role(role):
            raise AuthError("invalid_signup_settings", status=422, reason="unknown role")
        if self._administers(role):
            raise AuthError("invalid_signup_settings", status=422, reason="role may not administer")

    @staticmethod
    def _domains(values: list[str]) -> list[str]:
        out: set[str] = set()
        for value in values:
            domain = value.strip().lower().removeprefix("@")
            if not domain:
                continue
            if "." not in domain or " " in domain or "@" in domain or len(domain) > 253:
                raise AuthError("invalid_signup_settings", status=422, reason="bad domain")
            out.add(domain)
        return sorted(out)

    async def update(
        self,
        session: AsyncSession,
        *,
        mode: str,
        role: str | None = None,
        domains: list[str] | None = None,
        require_verified: bool = False,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        if mode not in MODES:
            raise AuthError("invalid_signup_settings", status=422, reason="unknown mode")
        self._check_role(role)
        clean = self._domains(domains or [])
        if require_verified and not await self.q.email.enabled(session):
            raise Conflict("email_not_set_up")  # nobody could ever verify
        value = {"mode": mode, "role": role, "domains": clean, "require_verified": require_verified}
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
            self.q.email.queue(
                session,
                owner.email,
                "Someone tried to register your email address",
                "Someone asked to create a QAuth account with this address, which already has "
                "one. Nothing changed. If it was you, sign in or use 'Forgot your password'; "
                "otherwise you can ignore this message.",
                project=project,
            )
            self.q.audit.write(
                session,
                Events.REGISTERED,
                outcome="failure",
                ctx=ctx,
                identifier=attempt.email,
                details={"source": "open", "reason": "email_taken"},
            )
            await session.commit()
        attempt.email_verified = False
        attempt.mfa_enabled = False
        return attempt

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
        user = q.accounts._new_user(email, password, display_name, is_admin=False)
        user.self_registered = True
        session.add(user)
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()
            if not await q.email.enabled(session):
                raise Conflict("email_taken") from None
            return await self._already_registered(session, user, ctx)
        # With working email the role waits until the address is proven (`grant_pending_role`, called
        # when the link is opened): the domain allow-list and the role must not be reachable with a
        # mailbox the person does not own. Without email nobody could ever verify, so it is given now.
        role = None
        if not await q.email.enabled(session):
            role = await self.grant_pending_role(session, user)
        q.audit.write(
            session,
            Events.REGISTERED,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"source": "open", "role": role},
        )
        await session.commit()
        await q.recovery.send_verification(session, user)
        await self.announce_role(user, role)
        return user

    async def grant_pending_role(self, session: AsyncSession, user: User) -> str | None:
        """Give a self-registered account the open sign-up role, once. Adds the rows and returns the
        role; the caller commits and then calls `announce_role`. Nothing happens when the account
        did not come from open sign-up, sign-up is no longer open, no role is set, the saved role
        stopped being allowed (roles can be redefined after it was chosen) or it is already held."""
        q = self.q
        if not user.self_registered:
            return None
        if user.realm_id != INSTANCE_REALM_ID:
            return await self._grant_pool_access(session, user)
        cfg = await self.settings(session)
        role = cfg["role"] or None
        if cfg["mode"] != "open" or role is None:
            return None
        try:
            self._check_role(role)
        except AuthError:
            log.warning("open sign-up role %r is no longer allowed; account made without it", role)
            return None
        held = await session.execute(
            select(RoleAssignment.id).where(
                RoleAssignment.user_id == user.id,
                RoleAssignment.role == role,
                RoleAssignment.scope_type == "instance",
            )
        )
        if held.first() is not None:
            return None
        await q.rbac.sync_roles(session)
        q.accounts.start_mfa_grace(user, role)
        session.add(RoleAssignment(user_id=user.id, role=role, scope_type="instance", scope_id=""))
        return role

    async def announce_role(self, user: User, role: str | None) -> None:
        if role and user.realm_id != INSTANCE_REALM_ID:
            for client_id in getattr(user, "_announce_scopes", []):
                await self.q.events.emit(
                    events.ROLE_CHANGED,
                    user_id=user.id,
                    role=role,
                    scope_type="project",
                    scope_id=client_id,
                    action="assigned",
                )
            return
        if role:
            await self.q.events.emit(
                events.ROLE_CHANGED,
                user_id=user.id,
                role=role,
                scope_type="instance",
                scope_id="",
                action="assigned",
            )
