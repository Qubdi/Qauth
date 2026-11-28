# SPDX-License-Identifier: Apache-2.0
"""qauth as an OpenID Connect provider ("one login for several products"). Off by default.

Authorization code flow with PKCE (S256, required for every client). Clients are registered by an
admin with exact redirect URIs. Tokens are signed with the same Ed25519 keys as everything else
(`id_token_signing_alg_values_supported: ["EdDSA"]`). The ID token says who the person is (`sub`, email, name) and nothing about what they may do:
each product keeps its own roles, keyed on `sub`.

A product opens its own session after verifying the ID token. One that wants to stay signed in
past the short access token asks for the `offline_access` scope (and its client is allowed it) and
gets a refresh token: it is bound to the sign-in it came from, lives while that session does, is
replaced on every use, and is withdrawn if one is used twice. A product can end its session here
(RP-initiated logout: `end_session_endpoint`) and withdraw a refresh token (`revocation_endpoint`).
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import InvalidToken
from ..keys import _b64
from ..models import (
    INSTANCE_REALM_ID,
    AuthSession,
    OidcClient,
    OidcGrant,
    OidcRefreshToken,
    User,
)
from ..security.assurance import acr_for, amr_for
from ..tokens import hash_token, new_opaque_token
from .oidc_provider_common import (
    _VERIFIER,
    OidcError,
)

if TYPE_CHECKING:
    from ..app import Qauth


class TokenMixin:
    """OidcProvider: token (split out of oidc_provider.py, REPO-031)."""

    if TYPE_CHECKING:  # what OidcProvider (the class this is mixed into) provides
        q: Qauth

        def _require_enabled(self) -> None: ...
        @staticmethod
        def issuer_for(base: str, realm_id: uuid.UUID) -> str: ...
        def _sign(self, ring: Any, claims: dict[str, Any]) -> str: ...
        async def _client(
            self, session: AsyncSession, client_id: str, *, lock: bool = False
        ) -> OidcClient | None: ...

    # ---- token ----

    async def _authenticate_client(
        self,
        session: AsyncSession,
        client_id: str,
        secret: str | None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> OidcClient:
        q, cfg = self.q, self.q.config
        key = f"oidc:client:{q.keyed.hash(client_id)}:{q.keyed.hash(ctx.ip_key)}"
        if await q.stores.throttle.check(session, key, q.clock()) is not None:
            raise OidcError(
                "invalid_client", status=401
            )  # too many wrong secrets from this address
        try:
            return await self._check_client(session, client_id, secret)
        except OidcError:
            await q.stores.throttle.fail(
                session,
                key,
                limit=cfg.login_attempts,
                window=cfg.login_window,
                lockout=cfg.lockout_seconds,
                now=q.clock(),
            )
            raise

    async def _check_client(
        self, session: AsyncSession, client_id: str, secret: str | None
    ) -> OidcClient:
        client = await self._client(session, client_id)
        fake = hash_token("not-a-secret")
        stored = client.secret_hash if client and client.secret_hash else fake
        presented = hash_token(secret) if secret else hash_token("")
        good = hmac.compare_digest(stored, presented)
        if client is None or not client.enabled:
            raise OidcError("invalid_client", status=401)
        if client.secret_hash is not None and not (secret and good):
            raise OidcError("invalid_client", status=401)
        return client

    async def _fail(
        self,
        session: AsyncSession,
        reason: str,
        client_id: str,
        ctx: RequestContext,
        error: OidcError,
    ) -> OidcError:
        verdict = await self.q.unauthenticated_failure(session, "oidc", ctx)
        if verdict is not None:
            self.q.audit.write(
                session,
                Events.OIDC_FAILED,
                outcome="failure",
                ctx=ctx,
                realm_id=await self.q.realms.of_client(session, client_id) or INSTANCE_REALM_ID,
                target_type="oidc_client",
                target_id=client_id[:64],
                details={
                    "reason": reason if verdict == "record" else "further_failures_not_recorded"
                },
            )
        await session.commit()
        return error

    async def exchange(
        self,
        session: AsyncSession,
        form: dict[str, str],
        *,
        basic: tuple[str, str] | None = None,
        issuer: str,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        """The token endpoint: trade a code (and the PKCE verifier) for tokens, or a refresh token
        for new ones."""
        self._require_enabled()
        q = self.q
        client_id = basic[0] if basic else form.get("client_id", "")
        secret = basic[1] if basic else form.get("client_secret")
        grant = form.get("grant_type")
        if grant not in ("authorization_code", "refresh_token"):
            raise OidcError("unsupported_grant_type")
        try:
            client = await self._authenticate_client(session, client_id, secret, ctx)
        except OidcError as exc:
            raise await self._fail(session, "client_authentication", client_id, ctx, exc) from None
        if grant == "refresh_token":
            return await self._exchange_refresh(session, form, client, issuer, ctx)
        try:
            claims = await q.keys.verify(session, form.get("code", ""), typ="oidc_code")
        except InvalidToken:
            raise await self._fail(
                session, "bad_code", client_id, ctx, OidcError("invalid_grant")
            ) from None
        bad = None
        if claims["cid"] != client.client_id:
            bad = "code_for_another_client"
        elif claims["ru"] != form.get("redirect_uri"):
            bad = "redirect_mismatch"
        else:
            verifier = form.get("code_verifier", "")
            if not _VERIFIER.fullmatch(verifier) or not hmac.compare_digest(
                _b64(hashlib.sha256(verifier.encode()).digest()).encode(), claims["cc"].encode()
            ):
                bad = "pkce_mismatch"
        if bad is None and not await q.stores.ephemeral.claim(
            session, f"oidc-code:{claims['jti']}", ttl=q.config.oidc_code_ttl + 60, now=q.clock()
        ):
            bad = "code_reused"  # a code is good once
        if bad == "code_reused":
            # a code used twice means a copy leaked: what the first use handed out is withdrawn
            await session.execute(
                delete(OidcRefreshToken).where(
                    OidcRefreshToken.session_id == uuid.UUID(claims["sid"]),
                    OidcRefreshToken.client_id == client.client_id,
                )
            )
        if bad is not None:
            raise await self._fail(session, bad, client_id, ctx, OidcError("invalid_grant"))
        user = await session.get(User, uuid.UUID(claims["sub"]))
        sess = await session.get(AuthSession, uuid.UUID(claims["sid"]))
        if user is None or user.status != "active" or sess is None or sess.revoked_at is not None:
            raise await self._fail(
                session, "session_gone", client_id, ctx, OidcError("invalid_grant")
            )
        return await self._respond(
            session,
            user,
            sess,
            client,
            claims["sc"],
            issuer=issuer,
            ctx=ctx,
            auth_time=claims["at"],
            aal=int(claims.get("aal", 1)),
            method=str(claims.get("am", "password")),
            own_second_step=bool(claims.get("pf")),
            nonce=claims.get("nonce"),
            grant="authorization_code",
        )

    async def _respond(
        self,
        session: AsyncSession,
        user: User,
        sess: AuthSession,
        client: OidcClient,
        scope: list[str],
        *,
        issuer: str,
        ctx: RequestContext,
        auth_time: int,
        aal: int,
        method: str,
        own_second_step: bool,
        nonce: str | None,
        grant: str,
    ) -> dict[str, Any]:
        """The tokens for one sign-in of a person to an app: an ID token, an access token and, for
        an app that asked for `offline_access`, a refresh token. Commits."""
        q = self.q
        now = int(q.clock().timestamp())
        issuer = self.issuer_for(issuer, user.realm_id)
        id_claims: dict[str, Any] = {
            "iss": issuer,
            "sub": str(user.id),
            "aud": client.client_id,
            "iat": now,
            "exp": now + q.config.oidc_id_token_ttl,
            "auth_time": auth_time,
            "sid": str(sess.id),
            "acr": acr_for(aal),
            "amr": amr_for(method, aal),
        }
        if own_second_step and "otp" not in id_claims["amr"]:
            id_claims["amr"] = [*id_claims["amr"], "otp"]  # this project's own authenticator
        if nonce:
            id_claims["nonce"] = nonce
        if "email" in scope:
            id_claims.update(email=user.email, email_verified=user.email_verified)
        if "profile" in scope and user.display_name:
            id_claims["name"] = user.display_name
        ring = await q.keys.ring(session, user.realm_id)  # the key of this person's pool
        id_token = self._sign(ring, id_claims)
        access_token = q.keys.issue(
            ring,
            sub=str(user.id),
            typ="oidc_access",
            ttl=600,
            claims={
                "aud": client.client_id,
                "scope": " ".join(scope),
                "sid": str(sess.id),  # lets userinfo notice a revoked session
            },
            issuer=issuer,  # the pool's own issuer, as in its ID tokens (SEC-230)
        )
        out: dict[str, Any] = {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 600,
            "id_token": id_token,
            "scope": " ".join(scope),
        }
        if "offline_access" in scope and "offline_access" in (client.scopes or []):
            out["refresh_token"] = self._new_refresh(session, sess, client, scope)
        try:
            async with session.begin_nested():
                session.add(
                    OidcGrant(session_id=sess.id, client_id=client.client_id, created_at=q.clock())
                )
        except IntegrityError:
            pass  # already recorded for this session and client
        q.audit.write(
            session,
            Events.OIDC_TOKEN,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
            target_type="oidc_client",
            target_id=client.client_id,
            details={"scope": scope, "grant": grant},
        )
        await session.commit()
        return out

    def _new_refresh(
        self, session: AsyncSession, sess: AuthSession, client: OidcClient, scope: list[str]
    ) -> str:
        now = self.q.clock()
        token = "qor_" + new_opaque_token(32)
        session.add(
            OidcRefreshToken(
                token_hash=hash_token(token),
                session_id=sess.id,
                client_id=client.client_id,
                scope=list(scope),
                created_at=now,
                expires_at=now + timedelta(seconds=self.q.config.oidc_refresh_ttl),
            )
        )
        return token

    async def _exchange_refresh(
        self,
        session: AsyncSession,
        form: dict[str, str],
        client: OidcClient,
        issuer: str,
        ctx: RequestContext,
    ) -> dict[str, Any]:
        """Trade a refresh token for new tokens (and a successor). The sign-in it came from must
        still be alive, and the app's own rules (members only, two-step) are checked again."""
        q, cfg = self.q, self.q.config
        now = q.clock()

        async def refuse(reason: str) -> OidcError:
            return await self._fail(
                session, reason, client.client_id, ctx, OidcError("invalid_grant")
            )

        presented = form.get("refresh_token", "")
        row = (
            await session.execute(
                select(OidcRefreshToken)
                .where(OidcRefreshToken.token_hash == hash_token(presented))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None or row.client_id != client.client_id:
            raise await refuse("bad_refresh_token")
        sess = await session.get(AuthSession, row.session_id, with_for_update={"key_share": True})
        user = await session.get(User, sess.user_id) if sess is not None else None
        if sess is None or user is None or sess.revoked_at is not None or row.expires_at <= now:
            raise await refuse("refresh_session_gone")
        if q.sessions._session_problem(sess, user, now) is not None:
            raise await refuse("refresh_session_gone")
        if await q.projects.check_sign_in(session, client, user, sess.auth_method, sess.proofs):
            raise await refuse("refresh_not_allowed")  # the app's rules changed: sign in again
        # narrowing the app's scopes (or taking offline_access away) applies to a token already issued
        allowed_scopes = {*(client.scopes or []), "openid"}
        scope: list[str] = [x for x in row.scope if x in allowed_scopes]
        if "offline_access" not in allowed_scopes:
            raise await refuse("refresh_not_allowed")
        if form.get("scope"):
            asked = form["scope"].split()
            if not set(asked) <= set(scope):
                raise await self._fail(
                    session, "scope_widened", client.client_id, ctx, OidcError("invalid_scope")
                )
            scope = [x for x in scope if x in asked]
        if row.used_at is not None:
            within = now - row.used_at <= timedelta(seconds=cfg.refresh_grace)
            if not within or row.replays >= cfg.refresh_grace_max_replays:
                # a copy of the token was used: nothing this app holds for the sign-in stays valid
                await session.execute(
                    delete(OidcRefreshToken).where(
                        OidcRefreshToken.session_id == sess.id,
                        OidcRefreshToken.client_id == client.client_id,
                    )
                )
                q.audit.write(
                    session,
                    Events.OIDC_REFRESH_REUSE,
                    outcome="failure",
                    actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
                    ctx=ctx,
                    target_type="oidc_client",
                    target_id=client.client_id,
                )
                await session.commit()
                raise OidcError("invalid_grant")
            row.replays += 1  # a retry after a lost answer: hand out a successor again
            # SEC-033: the successor handed out earlier must not stay a second, unwatched chain. Mark
            # it used: it still works inside the grace window, and is reuse after it.
            await session.execute(
                update(OidcRefreshToken)
                .where(
                    OidcRefreshToken.session_id == sess.id,
                    OidcRefreshToken.client_id == client.client_id,
                    OidcRefreshToken.used_at.is_(None),
                )
                .values(used_at=now)
            )
        else:
            row.used_at = now
        # SEC-232: using an app's refresh token is not the person being there, so it does not
        # slide the sign-in's idle window (last_seen_at). The app's refresh stops when the
        # sign-in's own idle or absolute limit passes (checked above), like the browser's.
        # SEC-227: used tokens stay (up to `refresh_used_history`), so reuse is caught long after the rotation
        stale = (
            select(OidcRefreshToken.id)
            .where(
                OidcRefreshToken.session_id == sess.id,
                OidcRefreshToken.client_id == client.client_id,
                OidcRefreshToken.used_at.is_not(None),
            )
            .order_by(OidcRefreshToken.used_at.desc(), OidcRefreshToken.id.desc())
            .offset(cfg.refresh_used_history)
        )
        await session.execute(delete(OidcRefreshToken).where(OidcRefreshToken.id.in_(stale)))
        proofs = sess.proofs or []
        return await self._respond(
            session,
            user,
            sess,
            client,
            scope,
            issuer=issuer,
            ctx=ctx,
            auth_time=int(sess.created_at.timestamp()),
            aal=2 if client.client_id in proofs else sess.aal,
            method=sess.auth_method,
            own_second_step=client.client_id in proofs,
            nonce=None,
            grant="refresh_token",
        )
