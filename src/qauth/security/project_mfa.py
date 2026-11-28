# SPDX-License-Identifier: Apache-2.0
"""A person's authenticator app for one project.

Each project has its own secret, so its QR code is different and the entry in the authenticator
app carries the project's name. Codes for one project never work for another. Recovery codes are
per project as well. A session records which projects' second step it has passed (`proofs`),
and `/auth/oidc/authorize` asks for that before letting a person into a project that requires it.

Security keys stay on the account: they are bound to this site, not to a project.
"""

from __future__ import annotations

import hmac
import re
import secrets
from typing import TYPE_CHECKING

import pyotp
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import AuthError, Conflict, InvalidCredentials, NotFound
from ..identity.impersonation import forbid_impersonated
from ..models import INSTANCE_REALM_ID, AuthSession, OidcClient, ProjectMfa, User
from ..principal import Principal
from ..tokens import hash_token

if TYPE_CHECKING:
    import uuid

    from ..app import Qauth

DIGITS, INTERVAL, DRIFT_STEPS, RECOVERY_CODES = 6, 30, 1, 8
_NORMALIZE = re.compile(r"[\s-]")
_CODE = re.compile(r"[0-9]{6}")  # ASCII digits only (str.isdigit accepts others)


def _legacy_hash(code: str) -> str:
    """Codes issued before SEC-115 (48 bits, plain SHA-256) are still accepted once."""
    return hash_token(_NORMALIZE.sub("", code).lower())


def _new_code() -> str:
    raw = secrets.token_hex(10)  # 80 bits, like the account's own recovery codes
    return "-".join(raw[i : i + 5] for i in range(0, 20, 5))


class ProjectMfaService:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- helpers ----

    def _hash(self, code: str) -> str:
        """SEC-115: a keyed hash (the server secret), not a bare SHA-256 of a short code."""
        return self.q.keyed.hash("project-recovery:" + _NORMALIZE.sub("", code).lower())

    def _hashes(self, code: str) -> list[str]:
        return self.q.keyed.hashes("project-recovery:" + _NORMALIZE.sub("", code).lower())

    async def _client(self, session: AsyncSession, client_id: str) -> OidcClient:
        client = await self.q.oidc._client(session, client_id)
        if client is None or not client.enabled:
            raise NotFound("not_found")
        return client

    async def _user(self, session: AsyncSession, principal: Principal) -> User:
        forbid_impersonated(principal)
        user = await session.get(User, principal.user_id, with_for_update=True)
        if user is None:
            raise NotFound("not_found")
        return user

    async def _must_belong(self, session: AsyncSession, user: User, client: OidcClient) -> None:
        if user.realm_id != (client.realm_id or INSTANCE_REALM_ID):
            raise NotFound("not_found")  # an app's authenticator is for its own pool's people
        if await self.q.projects.members_only(
            session, client
        ) and not await self.q.projects.is_member(session, user.id, client.client_id):
            raise NotFound("not_found")  # does not reveal projects the person is not part of

    def _match(self, secret: str, code: str) -> int | None:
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

    def _key(self, user: User, client_id: str) -> str:
        return f"pmfa:{user.id.hex}:{client_id}"

    async def _guard(self, session: AsyncSession, user: User, client_id: str) -> None:
        if await self.q.stores.throttle.check(session, self._key(user, client_id), self.q.clock()):
            raise InvalidCredentials()

    async def _fail(
        self, session: AsyncSession, user: User, client_id: str, ctx: RequestContext, why: str
    ) -> None:
        cfg = self.q.config
        await self.q.stores.throttle.fail(
            session,
            self._key(user, client_id),
            limit=cfg.mfa_attempts,
            window=cfg.login_window,
            lockout=cfg.lockout_seconds,
            now=self.q.clock(),
        )
        self.q.audit.write(
            session,
            Events.MFA_FAILED,
            outcome="failure",
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"reason": "bad_code", "during": why, "project": client_id},
        )
        await session.commit()

    # ---- status ----

    async def status(
        self, session: AsyncSession, principal: Principal, client_id: str
    ) -> dict[str, object]:
        client = await self._client(session, client_id)
        user = await self._user(session, principal)
        await self._must_belong(session, user, client)
        row = await session.get(ProjectMfa, (user.id, client_id))
        sess = (
            await session.get(AuthSession, principal.session_id) if principal.session_id else None
        )
        return {
            "client_id": client_id,
            "name": client.name,
            "required": await self.q.projects.mfa_required(session, client),
            "enabled": bool(row and row.enabled),
            "verified_in_this_session": bool(sess and client_id in (sess.proofs or [])),
            "recovery_left": len(row.recovery) if row and row.enabled else 0,
        }

    # ---- set up ----

    async def begin(
        self, session: AsyncSession, principal: Principal, client_id: str
    ) -> tuple[str, str]:
        """Start an authenticator for this project. Returns (secret, otpauth link)."""
        client = await self._client(session, client_id)
        user = await self._user(session, principal)
        await self._must_belong(session, user, client)
        row = await session.get(ProjectMfa, (user.id, client_id), with_for_update=True)
        if row is not None and row.enabled:
            raise Conflict("mfa_already_enabled")
        secret = pyotp.random_base32()
        if row is None:
            row = ProjectMfa(
                user_id=user.id, client_id=client_id, created_at=self.q.clock(), recovery=[]
            )
            session.add(row)
        row.pending_enc = self.q.box.encrypt(secret)
        await session.commit()
        uri = pyotp.TOTP(secret, digits=DIGITS, interval=INTERVAL).provisioning_uri(
            name=user.email, issuer_name=client.name
        )
        return secret, uri

    async def confirm(
        self,
        session: AsyncSession,
        principal: Principal,
        client_id: str,
        code: str,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> list[str]:
        """Prove the app works with a code. Turns it on and returns the recovery codes (once).
        The session that did this counts as having passed the project's second step."""
        client = await self._client(session, client_id)
        user = await self._user(session, principal)
        await self._must_belong(session, user, client)
        row = await session.get(ProjectMfa, (user.id, client_id), with_for_update=True)
        if row is not None and row.enabled:
            raise Conflict("mfa_already_enabled")
        if row is None or row.pending_enc is None:
            raise AuthError("mfa_not_started", status=409)
        await self._guard(session, user, client_id)
        step = self._match(self.q.box.decrypt(row.pending_enc), code)
        if step is None:
            await self._fail(session, user, client_id, ctx, "enroll")
            raise AuthError("invalid_code", status=422)
        codes = [_new_code() for _ in range(RECOVERY_CODES)]
        row.secret_enc, row.pending_enc = row.pending_enc, None
        row.enabled, row.last_step = True, step
        row.recovery = [self._hash(c) for c in codes]
        await self.q.stores.throttle.reset(session, self._key(user, client_id))
        await self._remember(session, principal, client_id)
        self.q.audit.write(
            session,
            Events.PROJECT_MFA,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"action": "enrolled"},
        )
        await session.commit()
        return codes

    async def _remember(self, session: AsyncSession, principal: Principal, client_id: str) -> None:
        if principal.session_id is None:
            return
        sess = await session.get(AuthSession, principal.session_id, with_for_update=True)
        if sess is not None and client_id not in (sess.proofs or []):
            sess.proofs = [*(sess.proofs or []), client_id]  # a new list, so the change is saved

    # ---- using it ----

    async def verify(
        self,
        session: AsyncSession,
        principal: Principal,
        client_id: str,
        code: str,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> str:
        """Check a code (or a recovery code) for the project and mark this session as having
        passed it. Returns "totp" or "recovery"."""
        client = await self._client(session, client_id)
        user = await self._user(session, principal)
        await self._must_belong(session, user, client)
        row = await session.get(ProjectMfa, (user.id, client_id), with_for_update=True)
        if row is None or not row.enabled or row.secret_enc is None:
            raise AuthError("mfa_not_started", status=409)
        await self._guard(session, user, client_id)
        method: str | None = None
        normalized = _NORMALIZE.sub("", code)
        if _CODE.fullmatch(normalized):
            step = self._match(self.q.box.decrypt(row.secret_enc), normalized)
            if step is not None and step > row.last_step:
                claimed = await self.q.stores.ephemeral.claim(
                    session,
                    f"pmfa-step:{user.id.hex}:{client_id}:{step}",
                    ttl=INTERVAL * 4,
                    now=self.q.clock(),
                )
                if claimed:
                    row.last_step = step
                    method = "totp"
        else:
            wanted = {*self._hashes(code), _legacy_hash(code)}
            if any(h in wanted for h in (row.recovery or [])):
                row.recovery = [h for h in row.recovery if h not in wanted]  # a new list: used once
                method = "recovery"
        if method is None:
            await self._fail(session, user, client_id, ctx, "verify")
            raise InvalidCredentials()
        await self.q.stores.throttle.reset(session, self._key(user, client_id))
        await self._remember(session, principal, client_id)
        self.q.audit.write(
            session,
            Events.PROJECT_MFA,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"action": "verified", "method": method},
        )
        await session.commit()
        return method

    # ---- taking it away ----

    async def disable(
        self,
        session: AsyncSession,
        principal: Principal,
        client_id: str,
        code: str,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Turn the project's authenticator off. Needs a valid code for it (and, at the HTTP
        layer, a fresh step-up). A project that requires two-step will ask again at next sign-in."""
        await self.verify(session, principal, client_id, code, ctx=ctx)
        user = await self._user(session, principal)
        row = await session.get(ProjectMfa, (user.id, client_id), with_for_update=True)
        if row is not None:
            await session.delete(row)
        await self._strip_proofs(session, user.id, client_id)
        self.q.audit.write(
            session,
            Events.PROJECT_MFA,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"action": "disabled"},
        )
        await session.commit()

    @staticmethod
    async def _strip_proofs(session: AsyncSession, user_id: uuid.UUID, client_id: str) -> None:
        """Sessions that passed this project's second step lose that proof."""
        for sess in (
            await session.execute(
                select(AuthSession).where(
                    AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
                )
            )
        ).scalars():
            if client_id in (sess.proofs or []):
                sess.proofs = [p for p in sess.proofs if p != client_id]

    async def reset(
        self,
        session: AsyncSession,
        client_id: str,
        user_id: uuid.UUID,
        *,
        actor: Actor,
        ctx: RequestContext = NO_CONTEXT,
    ) -> bool:
        """An administrator clears a person's authenticator for one project (lost phone)."""
        row = await session.get(ProjectMfa, (user_id, client_id), with_for_update=True)
        if row is None:
            return False
        await session.delete(row)
        self.q.audit.write(
            session,
            Events.PROJECT_MFA,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"action": "reset", "user_id": str(user_id)},
        )
        await self._strip_proofs(session, user_id, client_id)
        user = await session.get(User, user_id)
        if user is not None:
            self.q.recovery.alert(
                session,
                user,
                "Two-step verification for a project was reset",
                "An administrator removed your authenticator for one of the projects you use.",
            )
        await session.commit()
        return True
