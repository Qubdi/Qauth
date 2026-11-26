# SPDX-License-Identifier: Apache-2.0
"""Accounts: bootstrap, admin-created users and registration through invitations.

These are service operations. Who may call them (`qauth.user.manage`, `qauth.invitation.manage`)
is enforced by the HTTP layer and by products through `rbac.require`.
"""

from __future__ import annotations

import asyncio
import csv
import io
import re
import time
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import events
from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import AuthError, Conflict, Forbidden, NotFound
from ..models import (
    INSTANCE_REALM_ID,
    AuthIdentity,
    InstanceSetting,
    Invitation,
    InvitationRedemption,
    ProjectMember,
    RoleAssignment,
    User,
)
from ..principal import Principal
from ..tokens import hash_token, new_opaque_token, tokens_equal

if TYPE_CHECKING:
    from ..app import Qauth

_EMAIL = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")  # no list or header syntax
INVITE_PREFIX = "qi_"
BULK_INVITE_MAX = 500  # addresses in one bulk invitation
_EMAIL_HEADERS = {"email", "e-mail", "email address", "mail", "emailaddress"}


def canonical_email(email: str) -> str:
    """The form emails are stored and looked up in (no validation)."""
    return unicodedata.normalize("NFKC", email.strip()).lower()  # fullwidth and similar forms


def normalize_email(email: str) -> str:
    value = canonical_email(email)
    if len(value) > 320 or "\x00" in value or not _EMAIL.match(value):
        raise AuthError("invalid_email", status=422)
    return value


def parse_invite_csv(text: str) -> list[str]:
    """The addresses in a CSV (or one address per line): the `email` column when there is a
    header, else the first column. Blank lines are skipped; nothing is validated here."""
    rows = [r for r in csv.reader(io.StringIO(text.lstrip("\ufeff"))) if r and any(c.strip() for c in r)]
    if not rows:
        return []
    column = 0
    header = [c.strip().lower() for c in rows[0]]
    named = [i for i, c in enumerate(header) if c in _EMAIL_HEADERS]
    if named:
        column, rows = named[0], rows[1:]
    return [r[column].strip() for r in rows if len(r) > column and r[column].strip()]


@dataclass
class BulkInviteResult:
    email: str
    status: str  # "invited", "skipped" or "failed"
    reason: str | None = None
    invitation_id: uuid.UUID | None = None
    token: str | None = None  # the link token, when it was not emailed


class InvitationInvalid(AuthError):
    """Unknown, expired, revoked, used-up or wrongly bound: all answer the same."""

    code = "invitation_invalid"
    status = 400


def _user_actor(user: User) -> Actor:
    return Actor("user", str(user.id), user.email, realm_id=_realm_of(user))


def _profile(user: User) -> dict[str, str]:
    """What an app is told about a new person: enough to set them up on its side."""
    out = {"email": user.email}
    if user.display_name:
        out["name"] = user.display_name
    return out


class Accounts:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        # SRV-046: "does not owe MFA enrollment" answers, kept briefly per person in this process
        self._not_owing: dict[uuid.UUID, tuple[float, tuple[bool, bool, object]]] = {}

    def forget_enrollment(self, user_id: uuid.UUID | None = None) -> None:
        """Drop the remembered answers (after a role or administrator change), one person or all."""
        if user_id is None:
            self._not_owing.clear()
        else:
            self._not_owing.pop(user_id, None)

    # ---- bootstrap ----

    async def bootstrap_open(self, session: AsyncSession) -> bool:
        """True while the first administrator can still be created through `bootstrap`: nobody
        has claimed it and either a setup token is set or open bootstrap is allowed."""
        cfg = self.q.config
        if cfg.setup_token is None and not cfg.allow_open_bootstrap:
            return False
        if (await session.execute(select(func.count()).select_from(User).where(User.realm_id == INSTANCE_REALM_ID))).scalar_one() > 0:
            return False
        claimed = await session.execute(
            select(InstanceSetting.key).where(InstanceSetting.key == "bootstrapped")
        )
        return claimed.first() is None

    async def bootstrap(
        self,
        session: AsyncSession,
        *,
        email: str,
        password: str,
        display_name: str = "",
        setup_token: str | None = None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> User:
        """Create the first user, who becomes the instance admin. Works only once: the claim on
        the `bootstrapped` setting is a unique row, so two parallel calls cannot both win."""
        cfg = self.q.config
        expected = cfg.setup_token
        if expected is None and not cfg.allow_open_bootstrap:
            raise Forbidden("setup_token_required")  # never hand the instance to the first caller
        if expected is not None:  # the token can be guessed, so tries are limited per address
            tries = await self.q.stores.throttle.hit(
                session,
                "bootstrap:" + self.q.keyed.hash(ctx.ip_key),
                window=cfg.login_window,
                now=self.q.clock(),
            )
            if tries > cfg.login_attempts:
                await session.commit()
                raise AuthError("rate_limited", status=429, retry_after=cfg.login_window)
        if expected is not None and not (
            setup_token is not None and tokens_equal(setup_token, expected)
        ):
            self.q.audit.write(
                session,
                Events.BOOTSTRAP,
                outcome="failure",
                ctx=ctx,
                details={"reason": "setup_token"},
            )
            await session.commit()
            raise Forbidden("setup_token_invalid")
        email = normalize_email(email)
        rules = await self.q.realms.password_rules(session)
        await self.q.check_password(password, email, policy=rules.policy)
        if (await session.execute(select(func.count()).select_from(User).where(User.realm_id == INSTANCE_REALM_ID))).scalar_one() > 0:
            raise Forbidden("signup_disabled")
        try:
            async with session.begin_nested():
                session.add(InstanceSetting(key="bootstrapped", value=True))
        except IntegrityError:
            raise Forbidden("signup_disabled") from None
        user = await self._new_user(email, password, display_name, is_admin=True)
        session.add(user)
        await session.flush()
        self.q.audit.write(
            session,
            Events.BOOTSTRAP,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        await session.commit()
        return user

    # ---- admin-created ----

    async def create_user(
        self,
        session: AsyncSession,
        *,
        email: str,
        password: str | None,
        display_name: str = "",
        is_admin: bool = False,
        must_change_password: bool = True,
        send_verification: bool = True,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        disabled: bool = False,
        disabled_by_directory: bool = False,
    ) -> User:
        """Create an account directly, in the instance pool or in `realm_id`. With a password it is a temporary one by default, so the
        person must choose their own at first sign-in. Without a password only SSO can sign in."""
        email = normalize_email(email)
        if password is not None:
            rules = await self.q.realms.password_rules(session, realm_id)
            await self.q.check_password(password, email, policy=rules.policy)
        user = await self._new_user(
            email,
            password,
            display_name,
            is_admin=is_admin,
            must_change_password=must_change_password and password is not None,
            realm_id=realm_id,
        )
        if disabled:  # SRV-089: born disabled, in the one transaction (SCIM "active": false)
            user.status = "disabled"
            user.disabled_by_directory = disabled_by_directory  # SEC-173
        session.add(user)
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()
            raise Conflict("email_taken") from None
        self.q.audit.write(
            session,
            Events.CREATED_BY_ADMIN,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"is_admin": is_admin},
        )
        await self.q.app_events.enqueue(session, user, "user.created", **_profile(user))
        if disabled:
            self.q.audit.write(
                session,
                Events.DISABLED,
                actor=actor,
                ctx=ctx,
                target_type="user",
                target_id=str(user.id),
            )
            await self.q.app_events.enqueue(session, user, "user.disabled")
        await session.commit()
        if disabled:
            await self.q.events.emit(events.USER_DISABLED, user_id=user.id)
        if send_verification and password is not None:
            await self.q.recovery.send_verification(session, user)
        return user

    # ---- registration with an invitation ----

    async def register(
        self,
        session: AsyncSession,
        *,
        token: str,
        email: str,
        password: str | None,
        display_name: str = "",
        ctx: RequestContext = NO_CONTEXT,
        identity: tuple[uuid.UUID, str] | None = None,
        email_verified: bool | None = None,
    ) -> User:
        """Redeem an invitation. `password=None` with an `identity` (provider id, subject) is the
        single sign-on path: the account has no password and the IdP vouches for the email. The use count, the new user and its role are written in one
        transaction under a row lock, so a one-use invitation has exactly one winner."""
        # SRV-042: instance-wide "closed" sign-up shuts out instance invitations only; an invitation
        # of a group or app belongs to that pool, whose own modes never include "closed".
        # SRV-302: look the invitation up first, so a token that does not exist never reaches the
        # (network) breached-password lookup.
        row = (
            await session.execute(
                select(Invitation.project).where(Invitation.token_hash == hash_token(token))
            )
        ).first()
        project = row[0] if row is not None else None
        pool = INSTANCE_REALM_ID
        if project:
            pool = await self.q.realms.of_client(session, project)
        if pool in (None, INSTANCE_REALM_ID) and await self.q.signup.mode(session) == "closed":
            raise Forbidden("signup_disabled")
        now = self.q.clock()
        await self._rate_limit_redemptions(session, ctx)
        email = normalize_email(email)
        if password is not None:
            # a weak password never burns an invitation; the invitation's project adds its demands
            if pool is None:  # never fall back to the instance's own pool
                raise InvitationInvalid()
            if not await self.q.sso.password_login_enabled(session, pool):
                raise Forbidden("password_login_disabled")  # a pool that requires single sign-on
            rules = await self.q.realms.password_rules_of_client(session, project)
            await self.q.check_password(
                password, email, policy=rules.policy, breach_lookup=row is not None
            )

        inv = (
            await session.execute(
                select(Invitation)
                .where(Invitation.token_hash == hash_token(token))
                .with_for_update()
            )
        ).scalar_one_or_none()
        reason = None
        if inv is None:
            reason = "unknown"
        elif inv.revoked_at is not None:
            reason = "revoked"
        elif inv.expires_at <= now:
            reason = "expired"
        elif inv.uses >= inv.max_uses:
            reason = "used_up"
        elif inv.email is not None and inv.email != email:
            reason = "email_mismatch"
        elif email_verified is False:
            reason = "email_unverified"  # an IdP sign-up needs an email the IdP vouches for
        if reason is None and inv is not None and (inv.make_admin or inv.role) and inv.created_by:
            # SEC-116: an invitation that grants rights is only as good as the person who made it:
            # once they are disabled, erased or no longer an administrator it is dead
            creator = await session.get(User, inv.created_by)
            if creator is None or creator.status != "active" or (inv.make_admin and not creator.is_admin):
                reason = "creator_gone"
        if reason is not None:
            rejected_in = (
                await self.q.realms.of_client(session, inv.project) if inv and inv.project else None
            )
            self.q.audit.write(
                session,
                Events.INVITATION_REJECTED,
                outcome="failure",
                ctx=ctx,
                realm_id=rejected_in,
                target_type="invitation",
                target_id=str(inv.id) if inv else "",
                details={"reason": reason},
                identifier=email,
            )
            await session.commit()
            raise InvitationInvalid()
        assert inv is not None

        realm_id = INSTANCE_REALM_ID
        if inv.project:  # an invitation to an app puts the person in that app's pool
            found = await self.q.realms.of_client(session, inv.project)
            if found is None:
                await session.commit()
                raise InvitationInvalid()
            realm_id = found
        inv_project = inv.project
        user = await self._new_user(
            email,
            password,
            display_name,
            is_admin=inv.make_admin and realm_id == INSTANCE_REALM_ID,
            realm_id=realm_id,
        )
        user.email_verified = (
            email_verified if email_verified is not None else bool(inv.emailed and inv.email)
        )
        session.add(user)
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()  # nothing consumed
            # SEC-126: when mail works, answer like sign-up does (as if it had worked, and tell
            # the owner), so an open invitation cannot be used to look up who has an account.
            # A single-sign-on redemption keeps the plain conflict: the provider vouched for the address.
            if identity is None and await self.q.email.enabled(session, project=inv_project):
                owner = await self.get_by_email(session, email, realm_id)
                if owner is not None:
                    self.q.email.queue(
                        session,
                        owner.email,
                        "Someone tried to register your email address",
                        "Someone used an invitation to create a QAuth account with this address, "
                        "which already has one. Nothing changed. If it was you, sign in or use "
                        "'Forgot your password'; otherwise you can ignore this message.",
                        project=inv_project,
                    )
                    await session.commit()
                user.email_verified = False
                user.mfa_enabled = False
                return user
            raise Conflict("email_taken") from None
        if identity is not None:
            session.add(
                AuthIdentity(
                    user_id=user.id,
                    provider_id=identity[0],
                    subject=identity[1],
                    email=email,
                    created_at=now,
                )
            )
        inv.uses += 1
        session.add(InvitationRedemption(invitation_id=inv.id, user_id=user.id, redeemed_at=now))
        assigned = False
        await self.q.rbac.sync_roles(session)
        scope_type, scope_id = inv.scope_type, inv.scope_id
        if inv.project:  # an invitation to an app makes the person a member (and maybe its administrator)
            session.add(
                ProjectMember(
                    user_id=user.id,
                    client_id=inv.project,
                    is_admin=inv.project_admin,
                    created_at=now,
                    added_by=inv.created_by,
                )
            )
            if inv.project_admin:
                self.start_mfa_grace(user, "admin")
        elif inv.role and self.q.registry.has_role(inv.role):  # QAuth's own people only
            self.start_mfa_grace(user, inv.role)
            session.add(
                RoleAssignment(
                    user_id=user.id, role=inv.role, scope_type=scope_type, scope_id=scope_id
                )
            )
            assigned = True
        self.q.audit.write(
            session,
            Events.REGISTERED,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={
                "invitation_id": str(inv.id),
                "role": inv.role,
                "is_admin": inv.make_admin,
                "app_administrator": inv.project_admin,
            },
        )
        self.q.audit.write(
            session,
            Events.INVITATION_REDEEMED,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="invitation",
            target_id=str(inv.id),
        )
        await self.q.app_events.enqueue(session, user, "user.created", **_profile(user))
        await session.commit()
        await self.q.recovery.send_verification(session, user)  # no-op if verified or no email
        if assigned:
            await self.q.events.emit(
                events.ROLE_CHANGED,
                user_id=user.id,
                role=inv.role,
                scope_type=scope_type,
                scope_id=scope_id,
                action="assigned",
            )
        return user

    async def _rate_limit_redemptions(self, session: AsyncSession, ctx: RequestContext) -> None:
        cfg = self.q.config
        key = "redeem:" + self.q.keyed.hash(ctx.ip_key)
        count = await self.q.stores.throttle.hit(
            session, key, window=cfg.login_window, now=self.q.clock()
        )
        await session.commit()
        if count > cfg.redeem_attempts:
            raise AuthError("rate_limited", status=429, retry_after=cfg.login_window)

    # ---- helpers ----

    async def _new_user(
        self,
        email: str,
        password: str | None,
        display_name: str,
        *,
        is_admin: bool,
        must_change_password: bool = False,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
    ) -> User:
        cfg = self.q.config
        now = self.q.clock()
        if is_admin and realm_id != INSTANCE_REALM_ID:
            raise AuthError("admin_only_in_instance", status=422)  # only QAuth's own people administer it
        return User(
            id=uuid.uuid4(),
            realm_id=realm_id,
            email=email,
            display_name=display_name.replace("\x00", "").strip()[:200],
            password_hash=None if password is None else await asyncio.to_thread(self.q.hasher.hash, password),
            is_admin=is_admin,
            must_change_password=must_change_password,
            mfa_grace_until=(now + timedelta(days=cfg.mfa_grace_days)) if is_admin else None,
            created_at=now,
        )

    async def mfa_enrollment_required(self, session: AsyncSession, user: User) -> bool:
        """True when this person must have MFA, has none, and the grace period is over. MFA is
        required for instance admins and for holders of the roles in `mfa_required_roles`."""
        cfg = self.q.config
        if not cfg.mfa_admins_required or user.mfa_enabled or user.password_hash is None:
            return False  # no password means sign-in is by SSO, and the IdP owns the second factor
        grace = user.mfa_grace_until
        if grace is not None and grace > self.q.clock():
            return False  # still inside the grace period
        if user.is_admin:
            return True
        # Only "no" is remembered (30 seconds, and only while the person's own flags are the same):
        # a "yes" is always recomputed, so a newly required person is never let through for long.
        state = (user.is_admin, user.mfa_enabled, grace)
        seen = self._not_owing.get(user.id)
        if seen is not None and seen[1] == state and time.monotonic() - seen[0] < 30:
            return False
        if not await self._owes_enrollment(session, user):
            if len(self._not_owing) >= 10_000:
                self._not_owing.clear()
            self._not_owing[user.id] = (time.monotonic(), state)
            return False
        return True

    async def _owes_enrollment(self, session: AsyncSession, user: User) -> bool:
        cfg = self.q.config
        held = (
            await session.execute(
                select(RoleAssignment.id)
                .where(
                    RoleAssignment.user_id == user.id,
                    RoleAssignment.role.in_(cfg.mfa_required_roles),
                )
                .limit(1)
            )
        ).first()
        if held is not None:
            return True
        if "admin" in cfg.mfa_required_roles:  # the administrator flag of an app counts as `admin`
            flagged = (
                await session.execute(
                    select(ProjectMember.user_id)
                    .where(ProjectMember.user_id == user.id, ProjectMember.is_admin.is_(True))
                    .limit(1)
                )
            ).first()
            return flagged is not None
        return False

    def start_mfa_grace(self, user: User, role: str | None = None) -> None:
        """Give someone who just became subject to MFA (admin, or a required role) time to enroll."""
        cfg = self.q.config
        self.forget_enrollment(user.id)  # every promotion passes here: drop the remembered "no"
        if user.mfa_enabled or user.mfa_grace_until is not None or not cfg.mfa_admins_required:
            return
        if user.is_admin or (role is not None and role in cfg.mfa_required_roles):
            user.mfa_grace_until = self.q.clock() + timedelta(days=cfg.mfa_grace_days)

    def assert_not_restricted(self, principal: Principal) -> None:
        """Refuse everything except MFA enrollment for someone who still owes it."""
        if principal.restricted:
            raise Forbidden("mfa_enrollment_required")

    async def disable_user(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        by_directory: bool = False,
    ) -> None:
        """Disable an account and end all its sessions at once. `by_directory` records that the
        person's directory (SCIM) did it, so the directory may switch it on again; an
        administrator's disable is the administrator's to undo."""
        await self.lock_admins(session)
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if user.status != "disabled":
            if user.is_admin:
                await self._require_another_admin(session, user)
            user.status = "disabled"
            user.disabled_by_directory = by_directory
            self.q.audit.write(
                session,
                Events.DISABLED,
                actor=actor,
                ctx=ctx,
                target_type="user",
                target_id=str(user.id),
            )
            await self.q.app_events.enqueue(session, user, "user.disabled")
        await session.commit()
        await self.q.sessions.revoke_user_sessions(
            session, user_id, "user_disabled", ctx=ctx, actor=actor
        )
        await self.q.events.emit(events.USER_DISABLED, user_id=user_id)

    async def enable_user(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if user.status != "active":
            user.status = "active"
            user.disabled_by_directory = False
            self.q.audit.write(
                session,
                Events.ENABLED,
                actor=actor,
                ctx=ctx,
                target_type="user",
                target_id=str(user.id),
            )
            await self.q.app_events.enqueue(session, user, "user.enabled")
        await session.commit()
        await self.q.events.emit(events.USER_ENABLED, user_id=user_id)

    async def lock_admins(self, session: AsyncSession) -> None:
        """Lock every admin row, always in id order, before looking at or changing one. Two
        admins removing each other at the same moment then queue up, and the second one counts
        what the first left behind (without this each sees the other still active)."""
        await session.execute(
            select(User.id).where(User.is_admin.is_(True)).order_by(User.id).with_for_update()
        )

    async def _require_another_admin(self, session: AsyncSession, user: User) -> None:
        """Never leave the instance without an active administrator."""
        others = (
            await session.execute(
                select(func.count())
                .select_from(User)
                .where(
                    User.is_admin.is_(True),
                    User.status == "active",
                    User.id != user.id,
                    User.realm_id == INSTANCE_REALM_ID,  # a pool's administrator is not one of ours
                )
            )
        ).scalar_one()
        if others == 0:
            await (
                session.commit()
            )  # nothing changed yet; releases the row lock without expiring objects
            raise Conflict("last_admin")

    async def set_admin(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        is_admin: bool,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Make someone an instance admin, or take it away (never from the last active admin)."""
        await self.lock_admins(session)
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if user.realm_id != INSTANCE_REALM_ID:
            raise NotFound("user_not_found")  # instance administration is for the instance's people
        if user.is_admin != is_admin:
            if not is_admin:
                await self._require_another_admin(session, user)
            user.is_admin = is_admin
            if is_admin:
                self.start_mfa_grace(user)
            self.q.audit.write(
                session,
                Events.ADMIN_CHANGED,
                actor=actor,
                ctx=ctx,
                target_type="user",
                target_id=str(user.id),
                details={"is_admin": is_admin},
            )
        await session.commit()

    async def update_profile(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        display_name: str,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> User:
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        user.display_name = display_name.replace("\x00", "").strip()[:200]
        self.q.audit.write(
            session,
            Events.USER_UPDATED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        await session.commit()
        return user

    async def list_users(
        self,
        session: AsyncSession,
        *,
        search: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
    ) -> tuple[list[User], int]:
        """People of one pool (the instance's by default), newest first, with the total number
        matching (for paging)."""
        where = [User.realm_id == realm_id]
        search = (search or "").replace("\x00", "")
        if search:
            where.append(
                or_(
                    User.email.icontains(search.strip(), autoescape=True),
                    User.display_name.icontains(search.strip(), autoescape=True),
                )
            )
        if status:
            where.append(User.status == status)
        total = (
            await session.execute(select(func.count()).select_from(User).where(*where))
        ).scalar_one()
        rows = (
            (
                await session.execute(
                    select(User)
                    .where(*where)
                    .order_by(User.created_at.desc(), User.id)
                    .limit(max(1, min(limit, 1000)))
                    .offset(max(0, offset))
                )
            )
            .scalars()
            .all()
        )
        return list(rows), total

    async def get_by_email(
        self, session: AsyncSession, email: str, realm_id: uuid.UUID = INSTANCE_REALM_ID
    ) -> User | None:
        if "\x00" in email:  # Postgres refuses NUL in text, SQLite's LIKE stops at it
            return None
        return (
            await session.execute(
                select(User).where(
                    User.email == canonical_email(email), User.realm_id == realm_id
                )
            )
        ).scalar_one_or_none()

    async def get(self, session: AsyncSession, user_id: uuid.UUID) -> User:
        user = await session.get(User, user_id)
        if user is None:
            raise NotFound("user_not_found")
        return user


class Invitations:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def create(
        self,
        session: AsyncSession,
        *,
        role: str | None = None,
        scope_type: str = "instance",
        scope_id: str = "",
        make_admin: bool = False,
        project_admin: bool = False,
        email: str | None = None,
        ttl_days: int | None = None,
        max_uses: int = 1,
        send_email: bool = False,
        project: str | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        commit: bool = True,
    ) -> tuple[Invitation, str]:
        """Returns the invitation and its link token. The token is shown once; only its hash is
        stored. `commit=False` leaves the commit to the caller (bulk invitations, SRV-073)."""
        cfg = self.q.config
        await self.q.rbac.sync_roles(session)
        if role is not None and not self.q.registry.has_role(role):
            raise AuthError("unknown_role", status=422)
        if project is not None and role is not None:
            raise AuthError("invalid_invitation_scope", status=422)  # an app keeps its own roles
        if project_admin and project is None:
            raise AuthError("invalid_invitation_scope", status=422)
        if not 1 <= max_uses <= 10_000:
            raise AuthError("invalid_max_uses", status=422)
        if project is not None and not await self.q.projects.exists(session, project):
            raise AuthError("unknown_project", status=422)
        days = cfg.invite_ttl_days if ttl_days is None else ttl_days
        if not 0 < days <= 365:
            raise AuthError("invalid_ttl", status=422)
        token = INVITE_PREFIX + new_opaque_token()
        now = self.q.clock()
        realm_id = INSTANCE_REALM_ID
        if project is not None:
            realm_id = await self.q.realms.of_client(session, project) or INSTANCE_REALM_ID
        inv = Invitation(
            token_hash=hash_token(token),
            email=normalize_email(email) if email else None,
            role=role,
            scope_type=scope_type,
            scope_id=scope_id,
            make_admin=make_admin,
            project_admin=project_admin,
            project=project,
            realm_id=realm_id,
            expires_at=now + timedelta(days=days),
            max_uses=max_uses,
            created_by=uuid.UUID(actor.id) if actor.id else None,
            created_at=now,
        )
        session.add(inv)
        if send_email and inv.email and await self.q.email.enabled(session, project=project):
            link = await self.q.recovery.mail_link(
                session, "invite", token, "/register", "invite", client_id=project
            )
            self.q.email.queue(
                session,
                inv.email,
                "You have been invited",
                f"You have been invited. Open this link to create your account:\n\n{link}",
                project=project,
                realm_id=inv.realm_id,
            )
            inv.emailed = True
        await session.flush()
        self.q.audit.write(
            session,
            Events.INVITATION_CREATED,
            actor=actor,
            ctx=ctx,
            target_type="invitation",
            target_id=str(inv.id),
            details={
                "role": role,
                "make_admin": make_admin,
                "project_admin": project_admin,
                "max_uses": max_uses,
                "bound": bool(email),
            },
        )
        if commit:
            await session.commit()
        return inv, token

    async def create_many(
        self,
        session: AsyncSession,
        addresses: list[str],
        *,
        role: str | None = None,
        scope_type: str = "instance",
        scope_id: str = "",
        ttl_days: int | None = None,
        send_email: bool = False,
        project: str | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> list[BulkInviteResult]:
        """One single-use invitation, bound to its address, for each address. A bad address, one
        that repeats, one that already has an account in the pool and one with a live invitation
        for the same place are reported and skipped; the rest go ahead. Never makes administrators."""
        if len(addresses) > BULK_INVITE_MAX:
            raise AuthError("too_many_rows", status=422)
        realm_id = INSTANCE_REALM_ID
        if project:
            found = await self.q.realms.of_client(session, project)
            if found is None:
                raise NotFound("not_found")
            realm_id = found
        out: list[BulkInviteResult] = []
        seen: set[str] = set()
        for raw in addresses:
            try:
                email = normalize_email(raw)
            except AuthError:
                out.append(BulkInviteResult(raw[:320], "failed", "invalid_email"))
                continue
            if email in seen:
                out.append(BulkInviteResult(email, "skipped", "duplicate_in_list"))
                continue
            seen.add(email)
            has_account = await session.execute(
                select(User.id).where(User.realm_id == realm_id, User.email == email)
            )
            if has_account.first() is not None:
                out.append(BulkInviteResult(email, "skipped", "already_has_account"))
                continue
            live = await session.execute(
                select(Invitation.id).where(
                    Invitation.email == email,
                    Invitation.project.is_(None) if project is None else Invitation.project == project,
                    Invitation.revoked_at.is_(None),
                    Invitation.expires_at > self.q.clock(),
                    Invitation.uses < Invitation.max_uses,
                )
            )
            if live.first() is not None:
                out.append(BulkInviteResult(email, "skipped", "already_invited"))
                continue
            try:
                # one savepoint per address, one commit for the batch (SRV-073): a failed row
                # leaves the earlier ones in place
                async with session.begin_nested():
                    inv, token = await self.create(
                        session,
                        role=role,
                        scope_type=scope_type,
                        scope_id=scope_id,
                        email=email,
                        ttl_days=ttl_days,
                        send_email=send_email,
                        project=project,
                        actor=actor,
                        ctx=ctx,
                        commit=False,
                    )
            except AuthError as err:
                out.append(BulkInviteResult(email, "failed", err.code))
                continue
            out.append(
                BulkInviteResult(
                    email, "invited", invitation_id=inv.id, token=None if inv.emailed else token
                )
            )
        await session.commit()
        return out

    async def list(
        self,
        session: AsyncSession,
        *,
        active_only: bool = False,
        project: str | None = None,
        limit: int | None = None,
        offset: int = 0,
        invitation_id: uuid.UUID | None = None,
        instance_only: bool = False,
    ) -> list[Invitation]:
        """Newest first. `project` keeps only invitations made for that app (filtered in SQL,
        SRV-035); `limit` and `offset` page the list (SRV-051); both default to everything."""
        stmt = select(Invitation).order_by(Invitation.created_at.desc(), Invitation.id)
        if project is not None:
            stmt = stmt.where(
                Invitation.project == project,
                Invitation.scope_type == "project",
                Invitation.scope_id == project,
            )
        if instance_only:  # SEC-108: QAuth's own page lists QAuth's own invitations, not an app's
            stmt = stmt.where(
                Invitation.project.is_(None),
                or_(Invitation.realm_id == INSTANCE_REALM_ID, Invitation.realm_id.is_(None)),
            )
        if invitation_id is not None:
            stmt = stmt.where(Invitation.id == invitation_id)
        if limit is not None:
            stmt = stmt.limit(limit).offset(offset)
        if active_only:
            stmt = stmt.where(
                Invitation.revoked_at.is_(None),
                Invitation.expires_at > self.q.clock(),
                Invitation.uses < Invitation.max_uses,
            )
        return list((await session.execute(stmt)).scalars().all())

    async def redemptions(
        self,
        session: AsyncSession,
        invitation_id: uuid.UUID,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[tuple[InvitationRedemption, User | None]]:
        stmt = (
            select(InvitationRedemption, User)
            .join(User, User.id == InvitationRedemption.user_id, isouter=True)
            .where(InvitationRedemption.invitation_id == invitation_id)
            .order_by(InvitationRedemption.redeemed_at, InvitationRedemption.id)
        )
        if limit is not None:  # SRV-051
            stmt = stmt.limit(limit).offset(offset)
        rows = await session.execute(stmt)
        return [(r, u) for r, u in rows.all()]

    async def revoke(
        self,
        session: AsyncSession,
        invitation_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        instance_only: bool = False,
    ) -> None:
        inv = await session.get(Invitation, invitation_id, with_for_update=True)
        if inv is None or (
            instance_only
            and (inv.project is not None or inv.realm_id not in (None, INSTANCE_REALM_ID))
        ):
            raise NotFound("invitation_not_found")
        if inv.revoked_at is None:
            inv.revoked_at = self.q.clock()
            self.q.audit.write(
                session,
                Events.INVITATION_REVOKED,
                actor=actor,
                ctx=ctx,
                target_type="invitation",
                target_id=str(inv.id),
            )
        await session.commit()
