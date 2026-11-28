# SPDX-License-Identifier: Apache-2.0
"""Email flows: verification, forgotten password, email change, admin reset link, alerts."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import AuthError, Conflict, Forbidden, NotFound
from ..models import INSTANCE_REALM_ID, EmailToken, RecoveryCode, User, WebAuthnCredential
from ..principal import Principal
from ..tokens import hash_token, new_opaque_token
from .accounts import canonical_email, normalize_email
from .impersonation import forbid_impersonated

if TYPE_CHECKING:
    from ..app import Qauth

VERIFY, RESET, CHANGE = "verify_email", "reset_password", "change_email"


RESET_EMAILS_PER_ADDRESS = 10  # reset mails an hour to one address, whoever asks


@dataclass(frozen=True)
class ResetJob:
    """A checked forgot-password request, waiting for its mail and token work."""

    email_norm: str
    ctx: RequestContext
    allowed: bool
    realm_id: uuid.UUID = INSTANCE_REALM_ID
    client_id: str | None = None  # the app the person asked from: its reset page


log = logging.getLogger(__name__)
_warned_relative = False


class LinkInvalid(AuthError):
    """A verification, reset or confirmation link that is unknown, used or expired."""

    code = "link_invalid"
    status = 400


class Recovery:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- helpers ----

    def link(self, path: str, token: str, param: str = "token") -> str:
        base = (self.q.config.public_url or "").rstrip("/")
        global _warned_relative
        if not base and not _warned_relative:
            # SRV-050: refusing would break apps that rewrite the link themselves; say so once
            _warned_relative = True
            log.warning("public_url is not set: links in emails are relative and will not open")
        return f"{base}{path}?{param}={token}"

    async def mail_link(
        self,
        session: AsyncSession,
        kind: str,
        token: str,
        path: str,
        param: str = "token",
        *,
        user: User | None = None,
        client_id: str | None = None,
        realm_id: uuid.UUID | None = None,
    ) -> str:
        """The link a mail carries: into the app's own screens when the app said where (see
        `ProjectService.set_mail_links`), else QAuth's own page."""
        realm = realm_id if realm_id is not None else (user.realm_id if user is not None else None)
        own = await self.q.projects.mail_link(
            session, kind, token, client_id=client_id, realm_id=realm
        )
        return own or self.link(path, token, param)

    def alert(self, session: AsyncSession, user: User, subject: str, text: str) -> None:
        """Queue a security notice (no commit). Quietly does nothing when alerts are off or the
        email feature is not set up, because the outbox is simply never sent in that case."""
        if self.q.config.send_alerts and user.email:
            self.q.email.queue(
                session,
                user.email,
                subject,
                f"{text}\n\nIf this was not you, contact your administrator and change your password.",
                realm_id=user.realm_id,
            )

    async def _new_token(
        self,
        session: AsyncSession,
        user: User,
        purpose: str,
        ttl: timedelta,
        new_email: str | None = None,
    ) -> str:
        """Create a token and retire the person's earlier unused ones of the same purpose."""
        now = self.q.clock()
        await session.execute(
            update(EmailToken)
            .where(
                EmailToken.user_id == user.id,
                EmailToken.purpose == purpose,
                EmailToken.used_at.is_(None),
            )
            .values(used_at=now)
        )
        token = new_opaque_token()
        session.add(
            EmailToken(
                user_id=user.id,
                purpose=purpose,
                token_hash=hash_token(token),
                new_email=new_email,
                expires_at=now + ttl,
                created_at=now,
            )
        )
        return token

    async def _consume(self, session: AsyncSession, token: str, purpose: str) -> EmailToken:
        row = (
            await session.execute(
                select(EmailToken)
                .where(EmailToken.token_hash == hash_token(token), EmailToken.purpose == purpose)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None or row.used_at is not None or row.expires_at <= self.q.clock():
            await session.commit()
            raise LinkInvalid()
        row.used_at = self.q.clock()
        return row

    # ---- verification ----

    async def send_verification(self, session: AsyncSession, user: User) -> bool:
        """Email a verification link. False when email is not set up or the address is verified."""
        # a pool's people are mailed the way their app chose (a group's apps share the choice)
        project = (
            None
            if user.realm_id == INSTANCE_REALM_ID
            else await self.q.realms.any_client(session, user.realm_id)
        )
        if user.email_verified or not await self.q.email.enabled(session, project=project):
            return False
        token = await self._new_token(
            session, user, VERIFY, timedelta(hours=self.q.config.verify_token_hours)
        )
        self.q.email.queue(
            session,
            user.email,
            "Verify your email address",
            "Open this link to verify your email address:\n\n"
            + await self.mail_link(session, "verify", token, "/verify-email", user=user),
            project=project,
            realm_id=user.realm_id,
        )
        await session.commit()
        return True

    async def verify_email(
        self, session: AsyncSession, token: str, *, ctx: RequestContext = NO_CONTEXT
    ) -> None:
        row = await self._consume(session, token, VERIFY)
        user = await session.get(User, row.user_id, with_for_update=True)  # one verify at a time
        if user is None or user.status != "active":
            await session.commit()
            raise LinkInvalid()
        user.email_verified = True
        await self.q.signup.grant_pending_access(session, user)
        self.q.audit.write(
            session,
            Events.EMAIL_VERIFIED,
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
        )
        await session.commit()

    async def admin_mark_verified(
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
        user.email_verified = True
        await self.q.signup.grant_pending_access(
            session, user
        )  # a person who signed up to a pool joins its apps
        self.q.audit.write(
            session,
            Events.EMAIL_VERIFIED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"by": "admin"},
        )
        await session.commit()

    # ---- forgotten password ----

    async def forgot_password(
        self,
        session: AsyncSession,
        email: str,
        *,
        ctx: RequestContext = NO_CONTEXT,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
    ) -> None:
        """Always the same outcome for the caller. A reset link is sent only to an active account
        that has a password. Raises `not_available` (404) when email is not set up, because then
        an admin must reset passwords instead. Does all the work in this call; the HTTP route
        uses `forgot_password_check` and runs `forgot_password_send` after the response."""
        job = await self.forgot_password_check(session, email, ctx=ctx, realm_id=realm_id)
        await self.forgot_password_send(session, job)

    async def forgot_password_check(
        self,
        session: AsyncSession,
        email: str,
        *,
        ctx: RequestContext = NO_CONTEXT,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        client_id: str | None = None,
    ) -> ResetJob:
        """The part that happens before the answer: availability and the rate limits. It does
        the same work for a registered and an unknown address (nothing here looks the account
        up), so the answer takes the same time for both."""
        q, cfg = self.q, self.q.config
        if not await q.email.enabled(session):
            raise AuthError("not_available", status=404)
        now = q.clock()
        ip_key = "forgot:" + q.keyed.hash(ctx.ip_key)
        if (
            await q.stores.throttle.hit(session, ip_key, window=cfg.login_window, now=now)
            > cfg.login_attempts
        ):
            await session.commit()
            raise AuthError("rate_limited", status=429, retry_after=cfg.login_window)
        email_norm = canonical_email(email)
        # a small quota per (address, caller), so a stranger who keeps asking only uses up his
        # own share and cannot stop the owner from getting a link; and a higher ceiling per
        # address over all callers (only requests inside their own quota count towards it)
        who = email_norm if realm_id == INSTANCE_REALM_ID else f"{realm_id}:{email_norm}"
        pair_key = "forgot-p:" + q.keyed.hash(f"{who}|{ctx.ip_key}")
        too_many = await q.stores.throttle.hit(session, pair_key, window=3600, now=now) > 3
        if not too_many:
            acct_key = "forgot-a:" + q.keyed.hash(who)
            too_many = (
                await q.stores.throttle.hit(session, acct_key, window=3600, now=now)
                > RESET_EMAILS_PER_ADDRESS
            )
        await session.commit()
        return ResetJob(email_norm, ctx, not too_many, realm_id, client_id)

    async def forgot_password_send(self, session: AsyncSession, job: ResetJob) -> None:
        """Look the account up, write the reset token and queue the mail (the slow, revealing
        part). Runs after the answer was sent."""
        q, cfg = self.q, self.q.config
        user = await q.accounts.get_by_email(session, job.email_norm, job.realm_id)
        eligible = (
            user is not None and user.status == "active" and user.password_hash and job.allowed
        )
        if eligible and user is not None:
            token = await self._new_token(
                session, user, RESET, timedelta(minutes=cfg.reset_token_minutes)
            )
            link = await self.mail_link(
                session, "reset", token, "/reset-password", user=user, client_id=job.client_id
            )
            q.email.queue(
                session,
                user.email,
                "Reset your password",
                f"Open this link to choose a new password (it works once and expires in "
                f"{cfg.reset_token_minutes} minutes):\n\n{link}\n\n"
                "If you did not ask for this, ignore this message.",
                realm_id=user.realm_id,
                priority=1,  # SRV-301: a person is waiting for it
            )
        q.audit.write(
            session,
            Events.RESET_REQUESTED,
            ctx=job.ctx,
            realm_id=job.realm_id,
            identifier=job.email_norm,
            details={"sent": bool(eligible)},
        )
        await session.commit()

    async def admin_reset_link(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> str:
        """A one-time reset link for an admin to hand over (the way to reset without SMTP)."""
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if user.password_hash is None:  # an SSO-only account must not quietly gain password login
            await session.rollback()
            raise Conflict("no_password_account")
        token = await self._new_token(
            session, user, RESET, timedelta(minutes=self.q.config.reset_token_minutes)
        )
        self.q.audit.write(
            session,
            Events.RESET_LINK_ISSUED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        self.alert(
            session,
            user,
            "A password reset link was issued for your account",
            "An administrator created a password reset link for your account.",
        )
        await session.commit()
        return await self.mail_link(session, "reset", token, "/reset-password", user=user)

    async def reset_password(
        self,
        session: AsyncSession,
        token: str,
        new_password: str,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Finish a reset. The rules apply, every session and API token ends, other reset links
        die, and the person is notified. Two-step verification is NOT bypassed: the next sign-in
        still asks for a code, except on an account whose email was never verified (factors set
        before the owner arrived are removed)."""
        q = self.q
        row = await self._consume(session, token, RESET)
        breached = await q.lookup_breach(new_password)  # before the user row is locked (DB-061)
        user = await session.get(User, row.user_id, with_for_update=True)
        if user is None or user.status != "active":
            await session.commit()
            raise LinkInvalid()
        try:
            await q.credentials.apply_password(session, user, new_password, breached=breached)
        except AuthError:
            await session.rollback()  # the link stays usable after a weak or reused password
            raise
        await session.execute(
            update(EmailToken)
            .where(
                EmailToken.user_id == user.id,
                EmailToken.purpose == RESET,
                EmailToken.used_at.is_(None),
            )
            .values(used_at=q.clock())
        )
        actor = Actor("user", str(user.id), user.email, realm_id=_realm_of(user))
        revoked = await q.sessions.revoke_user_sessions(
            session, user.id, "password_reset", ctx=ctx, actor=actor, commit=False
        )
        await q.api_tokens.revoke_all_for_user(
            session, user.id, reason="password_reset", actor=actor, ctx=ctx, commit=False
        )
        await q.stores.throttle.reset(session, f"pwchange:{user.id.hex}")
        cleared = not user.email_verified
        if cleared:
            # the account was never proven to belong to anyone: whoever registered it first may
            # have set up the authenticator or keys. The link reached the address, so it is theirs.
            q.mfa._clear(user)
            user.email_verified = True
            await q.signup.grant_pending_access(session, user)
            await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
            await session.execute(
                delete(WebAuthnCredential).where(WebAuthnCredential.user_id == user.id)
            )
        q.audit.write(
            session,
            Events.PASSWORD_CHANGED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={
                "method": "reset_link",
                "sessions_revoked": len(revoked),
                "factors_cleared": cleared,
            },
        )
        self.alert(
            session,
            user,
            "Your password was reset",
            "The password of your account was reset with an email link.",
        )
        await session.commit()
        await q.sessions.notify_revoked(revoked, user.id, "password_reset")

    # ---- changing the email address ----

    async def request_email_change(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        new_email: str,
        password: str,
        mfa_code: str | None = None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Ask to change address. The new address must confirm before anything changes, and the
        old address is told."""
        forbid_impersonated(principal)
        q = self.q
        if not await q.email.enabled(session):
            raise AuthError("not_available", status=404)
        new_email = normalize_email(new_email)
        user = await session.get(User, principal.user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        # the sign-up domain list holds for a new address too
        cfg = (
            await q.signup.settings(session)
            if user.realm_id == INSTANCE_REALM_ID
            else await q.signup.pool_settings(session, user.realm_id)
        )
        allowed = (
            await q.domains.effective(session, user.realm_id, cfg["domains"])
            if user.realm_id != INSTANCE_REALM_ID
            else (cfg["domains"] or None)
        )
        if allowed is not None and new_email.rpartition("@")[2] not in allowed:
            raise Forbidden("email_domain_not_allowed")
        await q.credentials.check_current_password(
            session, user, password, event=Events.EMAIL_CHANGED, ctx=ctx
        )
        await q.mfa.require_code(session, user, mfa_code, ctx, principal)
        taken = await q.accounts.get_by_email(session, new_email, user.realm_id)
        if taken is not None:
            # answer exactly as for a free address, so this cannot be used to look up who has an
            # account; the owner of that address is told instead, and no link is ever sent
            q.email.queue(
                session,
                taken.email,
                "Someone tried to use your email address",
                "Someone asked to move another QAuth account to this address. Nothing changed; "
                "you can ignore this message.",
                realm_id=taken.realm_id,
            )
            q.audit.write(
                session,
                Events.EMAIL_CHANGED,
                outcome="failure",
                actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
                ctx=ctx,
                target_type="user",
                target_id=str(user.id),
                details={"reason": "email_taken"},
            )
            await session.commit()
            return
        token = await self._new_token(
            session, user, CHANGE, timedelta(hours=q.config.verify_token_hours), new_email
        )
        q.email.queue(
            session,
            new_email,
            "Confirm your new email address",
            "Open this link to confirm this address for your account:\n\n"
            + await self.mail_link(
                session, "email_change", token, "/confirm-email-change", user=user
            ),
            realm_id=user.realm_id,
        )
        self.alert(
            session,
            user,
            "An email change was requested",
            "Someone asked to move your account to a different email address.",
        )
        await session.commit()

    async def confirm_email_change(
        self, session: AsyncSession, token: str, *, ctx: RequestContext = NO_CONTEXT
    ) -> None:
        q = self.q
        row = await self._consume(session, token, CHANGE)
        user = await session.get(User, row.user_id, with_for_update=True)
        if user is None or not row.new_email or user.status != "active":
            await session.commit()
            raise LinkInvalid()
        old = user.email
        user.email, user.email_verified = row.new_email, True
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()
            raise Conflict("email_taken") from None
        # links sent to the old address (verify, reset) must not outlive the change
        await session.execute(
            update(EmailToken)
            .where(EmailToken.user_id == user.id, EmailToken.used_at.is_(None))
            .values(used_at=q.clock())
        )
        q.audit.write(
            session,
            Events.EMAIL_CHANGED,
            actor=Actor("user", str(user.id), row.new_email),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        q.email.queue(
            session,
            old,
            "Your email address was changed",
            f"The email address of your account was changed to {row.new_email}.",
            realm_id=user.realm_id,
        )
        await session.commit()
