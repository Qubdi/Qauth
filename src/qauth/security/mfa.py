# SPDX-License-Identifier: Apache-2.0
"""TOTP multi-factor authentication with recovery codes.

PLACEHOLDER parameters (6 digits, 30 s, SHA-1, one step of drift each way) until they are checked
against QBase. They are the defaults every authenticator app supports.
"""

from __future__ import annotations

import hmac
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pyotp
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import AuthError, Conflict, InvalidCredentials, InvalidToken, NotFound
from ..identity.impersonation import forbid_impersonated
from ..identity.sessions import LoginResult
from ..models import RecoveryCode, User, WebAuthnCredential
from ..principal import Principal
from ..tokens import hash_token

if TYPE_CHECKING:
    from ..app import Qauth

DIGITS, INTERVAL, DRIFT_STEPS, RECOVERY_CODES = 6, 30, 1, 10
_NORMALIZE = re.compile(r"[\s-]")
_CODE = re.compile(r"[0-9]{6}")  # ASCII digits only (str.isdigit accepts others)


@dataclass(frozen=True)
class EnrollmentStart:
    secret: str  # for manual entry
    uri: str  # otpauth:// link, shown as a QR code by the UI


def _user_actor(user: User) -> Actor:
    return Actor("user", str(user.id), user.email, realm_id=_realm_of(user))


def new_recovery_code() -> str:
    raw = secrets.token_hex(10)  # 80 bits
    return "-".join(raw[i : i + 5] for i in range(0, 20, 5))


def _legacy_hash_recovery(code: str) -> str:
    """Codes issued before 80-bit codes were stored as plain SHA-256; they still work once."""
    return hash_token(_NORMALIZE.sub("", code).lower())


class Mfa:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- enrollment ----

    async def begin_enrollment(
        self, session: AsyncSession, principal: Principal
    ) -> EnrollmentStart:
        """Start setting up an authenticator app. MFA stays off until a code is confirmed."""
        forbid_impersonated(principal)
        user = await self._user(session, principal.user_id)
        if user.mfa_secret_enc is not None:
            raise Conflict("mfa_already_enabled")
        secret = pyotp.random_base32()
        user.mfa_pending_enc = self.q.box.encrypt(secret)
        await session.commit()
        uri = pyotp.TOTP(secret, digits=DIGITS, interval=INTERVAL).provisioning_uri(
            name=user.email, issuer_name=self.q.config.totp_issuer
        )
        return EnrollmentStart(secret, uri)

    async def confirm_enrollment(
        self,
        session: AsyncSession,
        principal: Principal,
        code: str,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> list[str]:
        """Prove the app works by entering a code. Turns MFA on and returns the recovery codes,
        which are shown only now."""
        forbid_impersonated(principal)
        user = await self._user(session, principal.user_id, lock=True)
        if user.mfa_secret_enc is not None:
            raise Conflict("mfa_already_enabled")
        if user.mfa_pending_enc is None:
            raise AuthError("mfa_not_started", status=409)
        await self._guard(session, user, ctx)
        secret = self.q.box.decrypt(user.mfa_pending_enc)
        step = self._match(secret, code)
        if step is None:
            await self._fail(session, user, ctx, "enroll")
            raise AuthError("invalid_code", status=422)
        user.mfa_secret_enc, user.mfa_pending_enc = user.mfa_pending_enc, None
        user.mfa_enabled, user.mfa_last_step, user.mfa_grace_until = True, step, None
        codes = await self._new_recovery_codes(session, user.id)
        await self.q.stores.throttle.reset(session, self._key(user))
        self.q.audit.write(
            session,
            Events.MFA_ENROLLED,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        self.q.recovery.alert(
            session,
            user,
            "Two-step verification was turned on",
            "An authenticator app was added to your account.",
        )
        await session.commit()
        return codes

    # ---- checking codes ----

    def _match(self, secret: str, code: str) -> int | None:
        """The time step a TOTP code belongs to (within the allowed drift), or None."""
        code = _NORMALIZE.sub("", code)
        if not _CODE.fullmatch(code):
            return None
        totp = pyotp.TOTP(secret, digits=DIGITS, interval=INTERVAL)
        now = int(self.q.clock().timestamp())
        found: int | None = None
        for offset in range(-DRIFT_STEPS, DRIFT_STEPS + 1):  # always check every step
            moment = now + offset * INTERVAL
            if hmac.compare_digest(totp.at(moment), code) and found is None:
                found = moment // INTERVAL
        return found

    def _key(self, user: User) -> str:
        return f"mfa:{user.id.hex}"

    async def _guard(self, session: AsyncSession, user: User, ctx: RequestContext) -> None:
        """Refuse while the person's MFA attempts are locked (separate from password attempts)."""
        locked = await self.q.stores.throttle.check(session, self._key(user), self.q.clock())
        if locked is not None:
            self.q.audit.write(
                session,
                Events.MFA_FAILED,
                outcome="failure",
                actor=_user_actor(user),
                ctx=ctx,
                details={"reason": "locked"},
            )
            await session.commit()
            raise InvalidCredentials()

    async def _fail(self, session: AsyncSession, user: User, ctx: RequestContext, why: str) -> None:
        cfg = self.q.config
        await self.q.stores.throttle.fail(
            session,
            self._key(user),
            limit=cfg.mfa_attempts,
            window=cfg.login_window,
            lockout=cfg.lockout_seconds,
            now=self.q.clock(),
        )
        self.q.audit.write(
            session,
            Events.MFA_FAILED,
            outcome="failure",
            actor=_user_actor(user),
            ctx=ctx,
            details={"reason": "bad_code", "during": why},
        )
        await session.commit()

    async def check_code(
        self, session: AsyncSession, user: User, code: str, ctx: RequestContext = NO_CONTEXT
    ) -> str | None:
        """Verify a TOTP or recovery code for a user who has MFA on. Returns "totp", "recovery"
        or None. A TOTP code works once (its time step must be newer than the last used one) and
        a recovery code works once. The caller commits."""
        if not user.mfa_enabled:
            return None
        normalized = _NORMALIZE.sub("", code)
        if _CODE.fullmatch(normalized):
            if user.mfa_secret_enc is None:
                return None  # a security-key-only account has no authenticator app to check
            step = self._match(self.q.box.decrypt(user.mfa_secret_enc), normalized)
            if step is None or step <= user.mfa_last_step:
                return None
            claimed = await self.q.stores.ephemeral.claim(
                session, f"mfa-step:{user.id.hex}:{step}", ttl=INTERVAL * 4, now=self.q.clock()
            )
            if not claimed:
                return None
            user.mfa_last_step = step
            return "totp"
        row = (
            await session.execute(
                select(RecoveryCode)
                .where(
                    RecoveryCode.user_id == user.id,
                    RecoveryCode.code_hash.in_(
                        [*self._hash_recovery_all(code), _legacy_hash_recovery(code)]
                    ),
                    RecoveryCode.used_at.is_(None),
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None:
            return None
        row.used_at = self.q.clock()
        self.q.audit.write(
            session,
            Events.RECOVERY_CODE_USED,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        self.q.recovery.alert(
            session,
            user,
            "A recovery code was used",
            "One of your two-step recovery codes was just used to sign in.",
        )
        return "recovery"

    async def require_code(
        self,
        session: AsyncSession,
        user: User,
        code: str | None,
        ctx: RequestContext = NO_CONTEXT,
        principal: Principal | None = None,
    ) -> None:
        """For sensitive actions: when the user has MFA, a valid code must come with the request.
        Someone whose only factor is a security key has no code to type, so for them a fresh
        step-up (which needed their key) stands in, if the caller passes the principal."""
        if not user.mfa_enabled:
            return
        if (
            not code
            and user.mfa_secret_enc is None
            and principal is not None
            and self.q.stepup.is_fresh(principal)
        ):
            return
        if not code:
            raise AuthError("mfa_required", status=401)
        await self._guard(session, user, ctx)
        if await self.check_code(session, user, code, ctx) is None:
            await self._fail(session, user, ctx, "action")
            raise InvalidCredentials()
        await self.q.stores.throttle.reset(session, self._key(user))

    # ---- completing a login ----

    async def complete_login(
        self,
        session: AsyncSession,
        *,
        ticket: str,
        code: str | None = None,
        ctx: RequestContext = NO_CONTEXT,
        webauthn: dict[str, Any] | None = None,
    ) -> LoginResult:
        """Second step of a login: the MFA ticket from the password step plus a code (or a signed
        security-key assertion). Only now does a session exist. A ticket works once."""
        q, cfg = self.q, self.q.config
        claims = await q.keys.verify(session, ticket, typ="mfa")
        user = await session.get(User, uuid.UUID(claims["sub"]), with_for_update=True)
        emailed = claims.get("rk") == "email"  # a code sent because the sign-in looked unusual
        if user is None or user.status != "active" or (user.mfa_enabled == emailed):
            raise InvalidCredentials()
        if claims.get("sv") != user.session_version:
            raise InvalidCredentials()
        await self._guard(session, user, ctx)
        method: str | None
        if emailed:
            method = (
                "email"
                if webauthn is None and q.risk.code_matches(user, code or "", str(claims.get("ec", "")))
                else None
            )
        elif webauthn is not None:
            method = "webauthn"
            try:
                if "wch" not in claims:
                    raise InvalidCredentials()
                await q.passkeys.verify_assertion(session, user, str(claims["wch"]), webauthn)
            except InvalidCredentials:
                method = None
        else:
            method = await self.check_code(session, user, code or "", ctx)
        if method is None:
            await self._fail(session, user, ctx, "login")
            raise InvalidCredentials()
        if not await q.stores.ephemeral.claim(
            session, f"mfa-ticket:{claims['jti']}", ttl=cfg.mfa_ticket_ttl + 60, now=q.clock()
        ):
            await session.rollback()
            raise InvalidToken()
        await q.stores.throttle.reset(session, self._key(user))
        device = await q.sessions.sign_in_succeeded(session, user, ctx)
        pair = await q.sessions.start_session(session, user, ctx, method=f"password+{method}")
        await session.commit()
        return LoginResult(
            "ok",
            tokens=pair,
            must_change_password=user.must_change_password,
            mfa_enrollment_required=emailed and await q.accounts.mfa_enrollment_required(session, user),
            device_id=device,
        )

    # ---- managing MFA ----

    def _hash_recovery_all(self, code: str) -> list[str]:
        """The hash under the current key and, while the secret key is being rotated, the previous."""
        return self.q.keyed.hashes("recovery:" + _NORMALIZE.sub("", code))

    def _hash_recovery(self, code: str) -> str:
        """Keyed hash (HMAC under the instance key): a stolen database cannot be searched offline."""
        return self.q.keyed.hash("recovery:" + _NORMALIZE.sub("", code))

    async def _new_recovery_codes(self, session: AsyncSession, user_id: uuid.UUID) -> list[str]:
        await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
        codes = [new_recovery_code() for _ in range(RECOVERY_CODES)]
        for c in codes:
            session.add(RecoveryCode(user_id=user_id, code_hash=self._hash_recovery(c)))
        return codes

    async def regenerate_recovery_codes(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        code: str,
        ctx: RequestContext = NO_CONTEXT,
    ) -> list[str]:
        forbid_impersonated(principal)
        user = await self._user(session, principal.user_id, lock=True)
        if not user.mfa_enabled:
            raise AuthError("mfa_not_enabled", status=409)
        await self.require_code(session, user, code, ctx, principal)
        codes = await self._new_recovery_codes(session, user.id)
        self.q.audit.write(
            session,
            Events.RECOVERY_CODES_REGENERATED,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        await session.commit()
        return codes

    async def disable(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        password: str,
        code: str,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Turn MFA off. Needs the password and a current code; other sessions end."""
        forbid_impersonated(principal)
        q = self.q
        user = await self._user(session, principal.user_id, lock=True)
        if not user.mfa_enabled:
            raise AuthError("mfa_not_enabled", status=409)
        await q.credentials.check_current_password(
            session, user, password, event=Events.MFA_FAILED, ctx=ctx
        )
        await self.require_code(session, user, code, ctx, principal)
        self._clear(user)
        await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
        await session.execute(
            delete(WebAuthnCredential).where(WebAuthnCredential.user_id == user.id)
        )
        revoked = await q.sessions.revoke_user_sessions(
            session,
            user.id,
            "mfa_disabled",
            keep=principal.session_id,
            ctx=ctx,
            actor=_user_actor(user),
            commit=False,
        )
        q.audit.write(
            session,
            Events.MFA_DISABLED,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        self.q.recovery.alert(
            session,
            user,
            "Two-step verification was turned off",
            "Two-step verification was removed from your account.",
        )
        await session.commit()
        await q.sessions.notify_revoked(revoked, user.id, "mfa_disabled")

    async def admin_reset(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Remove someone's MFA (lost device). All their sessions end. An admin gets a fresh grace
        period to enroll again. The HTTP layer requires step-up for this."""
        q = self.q
        user = await self._user(session, user_id, lock=True)
        self._clear(user)
        if user.is_admin:
            user.mfa_grace_until = q.clock() + timedelta(days=q.config.mfa_grace_days)
        await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
        await session.execute(
            delete(WebAuthnCredential).where(WebAuthnCredential.user_id == user.id)
        )
        await q.stores.throttle.reset(session, self._key(user))
        revoked = await q.sessions.revoke_user_sessions(
            session, user.id, "mfa_reset", ctx=ctx, actor=actor, commit=False
        )
        q.audit.write(
            session,
            Events.MFA_RESET,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        self.q.recovery.alert(
            session,
            user,
            "Two-step verification was reset by an administrator",
            "An administrator removed two-step verification from your account.",
        )
        await session.commit()
        await q.sessions.notify_revoked(revoked, user.id, "mfa_reset")

    def _clear(self, user: User) -> None:
        user.mfa_enabled = False
        user.mfa_secret_enc = user.mfa_pending_enc = None
        user.mfa_last_step = 0

    async def _user(self, session: AsyncSession, user_id: uuid.UUID, lock: bool = False) -> User:
        user = await session.get(User, user_id, with_for_update=lock)
        if user is None:
            raise NotFound("user_not_found")
        return user
