# SPDX-License-Identifier: Apache-2.0
"""Security keys and passkeys (WebAuthn).

A key can be the only second factor, or sit beside an authenticator app. It works at sign-in and
for step-up. For other sensitive actions a person whose only factor is a key proves themselves with
a fresh step-up (or a recovery code).

A *passkey* is a key made as a discoverable credential whose holder was verified when it was made
(fingerprint, face or device PIN). It can sign someone in by itself, without a password and without
a second step: the device holds the key and checked it was them, which is two factors. Signing in
needs no email typed first: the browser offers the passkeys it holds for this site and the answer
names the person, so nothing is revealed about who has an account. Plain security keys never sign
anyone in alone.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from ..audit import NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import AuthError, Conflict, InvalidCredentials, InvalidToken, NotFound
from ..identity.impersonation import forbid_impersonated
from ..models import INSTANCE_REALM_ID, Realm, RecoveryCode, User, WebAuthnCredential
from ..principal import Principal

if TYPE_CHECKING:
    from ..app import Qauth

STATE_TTL = 300
MAX_KEYS = 10


@dataclass(frozen=True)
class Registered:
    id: uuid.UUID
    recovery_codes: list[str] | None  # shown once, only when this key is the first second factor


class Passkeys:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    def _rp(self) -> tuple[str, str, str]:
        """(relying party id, name, origin). Browsers only accept a key on the exact origin."""
        cfg = self.q.config
        parts = urlsplit(cfg.public_url or "")
        rp_id = cfg.webauthn_rp_id or parts.hostname
        origin = cfg.webauthn_origin or (
            f"{parts.scheme}://{parts.netloc}" if parts.netloc else None
        )
        if not rp_id or not origin:
            raise AuthError("webauthn_not_configured", status=404)
        return rp_id, cfg.webauthn_rp_name, origin

    def available(self) -> bool:
        try:
            self._rp()
        except AuthError:
            return False
        return True

    async def credentials(
        self, session: AsyncSession, user_id: uuid.UUID
    ) -> list[WebAuthnCredential]:
        rows = await session.execute(
            select(WebAuthnCredential)
            .where(WebAuthnCredential.user_id == user_id)
            .order_by(WebAuthnCredential.created_at, WebAuthnCredential.id)
        )
        return list(rows.scalars().all())

    async def _state(self, session: AsyncSession, user: User, challenge: bytes, op: str) -> str:
        ring = await self.q.keys.ring(session, user.realm_id)
        return self.q.keys.issue(
            ring,
            sub=str(user.id),
            typ="webauthn",
            ttl=STATE_TTL,
            claims={"ch": bytes_to_base64url(challenge), "op": op},
        )

    async def _read_state(self, session: AsyncSession, user: User, state: str, op: str) -> str:
        claims = await self.q.keys.verify(session, state, typ="webauthn")
        if claims["sub"] != str(user.id) or claims.get("op") != op:
            raise InvalidToken()
        if not await self.q.stores.ephemeral.claim(
            session, f"wa-state:{claims['jti']}", ttl=STATE_TTL + 60, now=self.q.clock()
        ):
            raise InvalidToken()  # a challenge answers once
        return str(claims["ch"])

    # ---- adding a key ----

    async def registration_options(
        self, session: AsyncSession, principal: Principal, *, passkey: bool = False
    ) -> tuple[dict[str, Any], str]:
        """Options for the browser's `navigator.credentials.create()`, plus a signed state to
        send back. Needs a fresh step-up, because a key is a way into the account. `passkey` asks
        for a discoverable credential with the person verified, which can then sign them in."""
        import json

        forbid_impersonated(principal)
        rp_id, rp_name, _ = self._rp()
        self.q.stepup.require(principal)
        user = await self.q.accounts.get(session, principal.user_id)
        existing = await self.credentials(session, user.id)
        if len(existing) >= MAX_KEYS:
            raise AuthError("too_many_keys", status=409)
        options = generate_registration_options(
            rp_id=rp_id,
            rp_name=rp_name,
            user_name=user.email,
            user_id=user.id.bytes,
            user_display_name=user.display_name or user.email,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=(
                    ResidentKeyRequirement.REQUIRED
                    if passkey
                    else ResidentKeyRequirement.DISCOURAGED
                ),
                user_verification=(
                    UserVerificationRequirement.REQUIRED
                    if passkey
                    else UserVerificationRequirement.PREFERRED
                ),
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id))
                for c in existing
            ],
        )
        return json.loads(options_to_json(options)), await self._state(
            session, user, options.challenge, "regpk" if passkey else "reg"
        )

    async def register(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        state: str,
        credential: dict[str, Any],
        name: str,
        passkey: bool = False,
        ctx: RequestContext = NO_CONTEXT,
    ) -> Registered:
        forbid_impersonated(principal)
        rp_id, _, origin = self._rp()
        self.q.stepup.require(principal)
        user = await session.get(User, principal.user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        # the state says what was asked for, so a plain key cannot be passed off as a passkey
        challenge = await self._read_state(session, user, state, "regpk" if passkey else "reg")
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=rp_id,
                expected_origin=origin,
                require_user_verification=passkey,
            )
        except Exception as exc:
            await session.commit()
            raise AuthError("invalid_security_key", status=422) from exc
        credential_id = bytes_to_base64url(verified.credential_id)
        taken = (
            await session.execute(
                select(WebAuthnCredential.id).where(
                    WebAuthnCredential.credential_id == credential_id
                )
            )
        ).first()
        if taken is not None:
            await session.commit()
            raise Conflict("security_key_exists")
        # SRV-340: the cap is checked again here, under the user row lock taken above, because
        # several `options` calls can be answered before any key is stored
        if len(await self.credentials(session, user.id)) >= MAX_KEYS:
            await session.commit()
            raise AuthError("too_many_keys", status=409)
        name = (name or "Security key").strip()[:120] or "Security key"
        row = WebAuthnCredential(
            user_id=user.id,
            credential_id=credential_id,
            public_key=bytes_to_base64url(verified.credential_public_key),
            sign_count=verified.sign_count,
            name=name,
            transports=[str(t) for t in credential.get("response", {}).get("transports", [])][:6],
            passkey=passkey,
            created_at=self.q.clock(),
        )
        session.add(row)
        codes: list[str] | None = None
        if not user.mfa_enabled:  # the first second factor: switch MFA on and issue recovery codes
            user.mfa_enabled, user.mfa_grace_until = True, None
            codes = await self.q.mfa._new_recovery_codes(session, user.id)
        await session.flush()
        self.q.audit.write(
            session,
            Events.PASSKEY_ADDED,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"name": name, "passkey": passkey},
        )
        self.q.recovery.alert(
            session,
            user,
            "A passkey was added" if passkey else "A security key was added",
            f"The {'passkey' if passkey else 'security key'} “{name}” was added to your account"
            + (", and can now sign in to it without a password." if passkey else "."),
        )
        await session.commit()
        return Registered(row.id, codes)

    # ---- using a key ----

    async def authentication_options(
        self, session: AsyncSession, user: User
    ) -> tuple[dict[str, Any], bytes] | None:
        """Options for `navigator.credentials.get()` for this person's keys, with the challenge
        (the caller stores it in a signed ticket or state). None if they have no keys."""
        import json

        rows = await self.credentials(session, user.id)
        if not rows or not self.available():
            return None
        rp_id, _, _ = self._rp()
        options = generate_authentication_options(
            rp_id=rp_id,
            user_verification=UserVerificationRequirement.PREFERRED,
            allow_credentials=[
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id)) for c in rows
            ],
        )
        return json.loads(options_to_json(options)), options.challenge

    async def assertion_state(
        self, session: AsyncSession, principal: Principal
    ) -> tuple[dict[str, Any], str]:
        """For step-up: options plus a signed state carrying the challenge."""
        user = await self.q.accounts.get(session, principal.user_id)
        made = await self.authentication_options(session, user)
        if made is None:
            raise AuthError("no_security_keys", status=409)
        options, challenge = made
        return options, await self._state(session, user, challenge, "auth")

    async def verify_assertion(
        self,
        session: AsyncSession,
        user: User,
        challenge: str,
        credential: dict[str, Any],
        *,
        state_token: str | None = None,
    ) -> None:
        """Check a signed assertion from one of the person's keys. Raises InvalidCredentials.
        With `state_token` the challenge is read (and consumed) from that signed state."""
        rp_id, _, origin = self._rp()
        if state_token is not None:
            challenge = await self._read_state(session, user, state_token, "auth")
        row = (
            await session.execute(
                select(WebAuthnCredential)
                .where(
                    WebAuthnCredential.credential_id == str(credential.get("id", "")),
                    WebAuthnCredential.user_id == user.id,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None:
            raise InvalidCredentials()
        try:
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=rp_id,
                expected_origin=origin,
                credential_public_key=base64url_to_bytes(row.public_key),
                credential_current_sign_count=row.sign_count,
                require_user_verification=False,
            )
        except Exception as exc:
            await self._note_clone(session, user, row, exc)
            raise InvalidCredentials() from exc
        row.sign_count, row.last_used_at = verified.new_sign_count, self.q.clock()

    async def _note_clone(
        self, session: AsyncSession, user: User, row: WebAuthnCredential, exc: Exception
    ) -> None:
        """SEC-362: an assertion whose counter did not go up means a second copy of the key may
        exist. The answer to the caller stays the one generic failure, but the owner is told and the
        audit log says so (and the key is kept: a counter can also slip on a device that resets it)."""
        if "sign count" not in str(exc).lower():
            return
        self.q.audit.write(
            session,
            Events.PASSKEY_CLONE_SUSPECTED,
            outcome="failure",
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            target_type="user",
            target_id=str(user.id),
            details={"credential": row.name},
        )
        self.q.recovery.alert(
            session,
            user,
            "A security key may have been copied",
            f"A sign-in with your security key '{row.name}' was refused because its use counter went "
            "backwards, which can mean a copy of the key exists. Remove the key and add it again "
            "if you did not expect this.",
        )
        await session.commit()  # the caller is about to refuse: keep the record

    # ---- signing in with a passkey ----

    async def login_options(
        self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID
    ) -> tuple[dict[str, Any], str]:
        """Options for `navigator.credentials.get()` with no person named: the browser lists the
        passkeys it holds for this site. The signed state carries the challenge and the pool the
        sign-in is for (the same for everyone, whether or not they have an account)."""
        import json

        rp_id, _, _ = self._rp()
        options = generate_authentication_options(
            rp_id=rp_id, user_verification=UserVerificationRequirement.REQUIRED
        )
        # SEC-300: an unknown app names a pool that does not exist; asking for its key ring would
        # make a signing key per call, so its state is signed by the instance's ring (it still
        # carries the made-up pool and fails at sign-in like any other wrong answer)
        known = realm_id == INSTANCE_REALM_ID or await session.get(Realm, realm_id) is not None
        ring = await self.q.keys.ring(session, realm_id if known else INSTANCE_REALM_ID)
        state = self.q.keys.issue(
            ring,
            sub="passkey-login",
            typ="webauthn",
            ttl=STATE_TTL,
            claims={"ch": bytes_to_base64url(options.challenge), "op": "pk", "rlm_": str(realm_id)},
        )
        return json.loads(options_to_json(options)), state

    async def find_for_login(
        self,
        session: AsyncSession,
        state: str,
        credential: dict[str, Any],
        realm_id: uuid.UUID,
    ) -> User:
        """Check a passkey assertion and return whose it is. Raises InvalidCredentials for anything
        wrong, always the same way. The caller then applies the usual rules for letting someone in."""
        rp_id, _, origin = self._rp()
        try:
            claims = await self.q.keys.verify(session, state, typ="webauthn")
        except InvalidToken:
            raise InvalidCredentials() from None
        if claims.get("op") != "pk" or claims.get("rlm_") != str(realm_id):
            raise InvalidCredentials()
        if not await self.q.stores.ephemeral.claim(
            session, f"wa-state:{claims['jti']}", ttl=STATE_TTL + 60, now=self.q.clock()
        ):
            raise InvalidCredentials()  # a challenge answers once
        row = (
            await session.execute(
                select(WebAuthnCredential)
                .where(
                    WebAuthnCredential.credential_id == str(credential.get("id", "")),
                    WebAuthnCredential.passkey.is_(True),
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        user = await session.get(User, row.user_id) if row is not None else None
        if row is None or user is None or user.realm_id != realm_id:
            raise InvalidCredentials()
        handle = (credential.get("response") or {}).get("userHandle")
        try:
            if handle is None or base64url_to_bytes(str(handle)) != user.id.bytes:
                raise InvalidCredentials()
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(str(claims["ch"])),
                expected_rp_id=rp_id,
                expected_origin=origin,
                credential_public_key=base64url_to_bytes(row.public_key),
                credential_current_sign_count=row.sign_count,
                require_user_verification=True,
            )
        except InvalidCredentials:
            raise
        except Exception as exc:
            await self._note_clone(session, user, row, exc)
            raise InvalidCredentials() from exc
        row.sign_count, row.last_used_at = verified.new_sign_count, self.q.clock()
        return user

    # ---- listing and removing ----

    async def remove(
        self,
        session: AsyncSession,
        principal: Principal,
        credential_row_id: uuid.UUID,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Remove a key (fresh step-up needed). Removing the last second factor turns MFA off."""
        forbid_impersonated(principal)
        self.q.stepup.require(principal)
        user = await session.get(User, principal.user_id, with_for_update=True)
        row = await session.get(WebAuthnCredential, credential_row_id)
        if user is None or row is None or row.user_id != user.id:
            raise NotFound("security_key_not_found")
        name = row.name
        await session.delete(row)
        await session.flush()
        if not await self.credentials(session, user.id) and user.mfa_secret_enc is None:
            user.mfa_enabled = False
            await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
        self.q.audit.write(
            session,
            Events.PASSKEY_REMOVED,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"name": name},
        )
        self.q.recovery.alert(
            session,
            user,
            "A security key was removed",
            f"The security key “{name}” was removed from your account.",
        )
        # a lost or stolen key may have left a sign-in behind: end the others, as turning MFA off does
        revoked = await self.q.sessions.revoke_user_sessions(
            session,
            user.id,
            "passkey_removed",
            keep=principal.session_id,
            ctx=ctx,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            commit=False,
        )
        await session.commit()
        await self.q.sessions.notify_revoked(revoked, user.id, "passkey_removed")
