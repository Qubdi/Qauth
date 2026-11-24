# SPDX-License-Identifier: Apache-2.0
"""qauth as an OpenID Connect provider ("one login for several products"). Off by default.

Authorization code flow with PKCE (S256, required for every client). Clients are registered by an
admin with exact redirect URIs. Tokens are signed with the same Ed25519 keys as everything else
(`id_token_signing_alg_values_supported: ["EdDSA"]`). The ID token carries the person's email and,
with the `roles` scope, their roles, so each product can map roles to what they may do there.
There are no refresh tokens: a product opens its own session after verifying the ID token.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import re
import secrets
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import httpx
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .app_events import check_uri
from .assurance import acr_for, amr_for
from .audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from .audit import realm_of as _realm_of
from .authz import Scope
from .config import RequestContext
from .errors import AuthError, Conflict, InvalidToken, NotFound
from .models import (
    INSTANCE_REALM_ID,
    AuthSession,
    InstanceSetting,
    Invitation,
    OidcClient,
    OidcGrant,
    ProjectMember,
    ProjectMfa,
    Realm,
    RoleAssignment,
    User,
)
from .sinks import ensure_public_host, pin_address
from .tokens import hash_token, new_opaque_token

if TYPE_CHECKING:
    from .app import Qauth

log = logging.getLogger(__name__)
SCOPES = ("openid", "profile", "email", "roles")
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
_VERIFIER = re.compile(r"[A-Za-z0-9\-._~]{43,128}")


class OidcError(AuthError):
    """An OAuth error in the shape RFC 6749 wants: `{"error": ..., "error_description": ...}`."""

    status = 400

    def __init__(self, error: str, description: str = "", status: int = 400) -> None:
        super().__init__(error, status=status, description=description)
        self.error, self.description = error, description


@dataclass(frozen=True)
class AuthorizeResult:
    kind: str  # "redirect" | "login" | "enroll" | "upgrade" | "error"
    url: str = ""
    error: OidcError | None = None


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def valid_redirect_uri(uri: str) -> bool:
    parts = urlsplit(uri)
    if parts.fragment or parts.username or not parts.hostname or "*" in uri:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1", "::1"}


class OidcProvider:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self._notices: set[asyncio.Task[None]] = set()
        q.events.on("session.revoked", self._on_session_revoked)

    def enabled(self) -> bool:
        return self.q.config.oidc_provider_enabled

    def _require_enabled(self) -> None:
        if not self.enabled():
            raise AuthError("not_available", status=404)

    # ---- clients (admin) ----

    async def create_client(
        self,
        session: AsyncSession,
        *,
        name: str,
        redirect_uris: list[str],
        scopes: list[str] | None = None,
        public: bool = False,
        backchannel_logout_uri: str | None = None,
        lifecycle_uri: str | None = None,
        realm_id: uuid.UUID | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> tuple[OidcClient, str | None]:
        """Register a product. Returns the client and its secret (shown once; None for a public
        client, which relies on PKCE alone). `realm_id` puts it in a group (its people are shared
        with the group's other apps); without it the app gets a pool of its own."""
        self._require_enabled()
        if not name.strip() or not redirect_uris or len(redirect_uris) > 10:
            raise AuthError("invalid_client_settings", status=422)
        if not all(valid_redirect_uri(u) for u in redirect_uris):
            raise AuthError("invalid_redirect_uri", status=422)
        granted = scopes or ["openid", "profile", "email"]
        if "openid" not in granted or not set(granted) <= set(SCOPES):
            raise AuthError("invalid_scope", status=422)
        if backchannel_logout_uri is not None:
            if not valid_redirect_uri(backchannel_logout_uri):
                raise AuthError("invalid_logout_uri", status=422)
            host = urlsplit(backchannel_logout_uri).hostname or ""
            await ensure_public_host(host, allow_private=self.q.config.allow_private_webhooks)
        if lifecycle_uri:
            await check_uri(self.q, lifecycle_uri)
        secret = None if public else new_opaque_token(32)
        if realm_id is None:
            realm = await self.q.realms.new_standalone(session, name)
            await session.flush()  # the pool row must exist before the app that points at it
        else:
            realm = await self.q.realms.get(session, realm_id)
            if realm.kind != "group":
                raise AuthError("invalid_realm", status=422)
        client = OidcClient(
            client_id="c_" + secrets.token_hex(12),
            realm_id=realm.id,
            name=name.strip()[:120],
            secret_hash=hash_token(secret) if secret else None,
            redirect_uris=list(redirect_uris),
            scopes=granted,
            backchannel_logout_uri=backchannel_logout_uri,
            lifecycle_uri=lifecycle_uri or None,
            enabled=True,
            created_at=self.q.clock(),
        )
        session.add(client)
        self.q.audit.write(
            session,
            Events.OIDC_CLIENT,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client.client_id,
            details={"name": client.name, "action": "created", "public": public},
        )
        await session.commit()
        return client, secret

    async def list_clients(self, session: AsyncSession) -> list[OidcClient]:
        return list((await session.execute(select(OidcClient).order_by(OidcClient.name))).scalars())

    async def _client(
        self, session: AsyncSession, client_id: str, *, lock: bool = False
    ) -> OidcClient | None:
        stmt = select(OidcClient).where(OidcClient.client_id == client_id)
        if lock:
            stmt = stmt.with_for_update()
        return (await session.execute(stmt)).scalar_one_or_none()

    async def update_client(
        self,
        session: AsyncSession,
        client_id: str,
        *,
        redirect_uris: list[str] | None = None,
        enabled: bool | None = None,
        rotate_secret: bool = False,
        lifecycle_uri: str | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> tuple[OidcClient, str | None]:
        """`lifecycle_uri`: an address to set it to, "" to stop sending events, None to leave it."""
        client = await self._client(session, client_id, lock=True)
        if client is None:
            raise NotFound("client_not_found")
        secret = None
        if redirect_uris is not None:
            if (
                not redirect_uris
                or len(redirect_uris) > 10
                or not all(valid_redirect_uri(u) for u in redirect_uris)
            ):
                raise AuthError("invalid_redirect_uri", status=422)
            client.redirect_uris = list(redirect_uris)
        if lifecycle_uri is not None:
            client.lifecycle_uri = await check_uri(self.q, lifecycle_uri) if lifecycle_uri else None
        if enabled is not None:
            client.enabled = enabled
        if rotate_secret:
            if client.secret_hash is None:
                raise Conflict("public_client_has_no_secret")
            secret = new_opaque_token(32)
            client.secret_hash = hash_token(secret)
        self.q.audit.write(
            session,
            Events.OIDC_CLIENT,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={
                "action": "updated",
                "enabled": client.enabled,
                "rotated": rotate_secret,
                "lifecycle": client.lifecycle_uri is not None,
            },
        )
        await session.commit()
        return client, secret

    async def delete_client(
        self,
        session: AsyncSession,
        client_id: str,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        client = await self._client(session, client_id, lock=True)
        if client is None:
            raise NotFound("client_not_found")
        # an open invitation to the project can no longer be redeemed (the member row needs it)
        await session.execute(
            update(Invitation)
            .where(Invitation.project == client_id, Invitation.revoked_at.is_(None))
            .values(revoked_at=self.q.clock())
        )
        await session.execute(delete(OidcGrant).where(OidcGrant.client_id == client_id))
        await session.execute(delete(ProjectMember).where(ProjectMember.client_id == client_id))
        await session.execute(delete(ProjectMfa).where(ProjectMfa.client_id == client_id))
        await session.execute(
            delete(RoleAssignment).where(
                RoleAssignment.scope_type == "project", RoleAssignment.scope_id == client_id
            )
        )
        await session.delete(client)
        await session.execute(
            delete(InstanceSetting).where(InstanceSetting.key == f"email:{client_id}")
        )  # its own SMTP settings go with it
        self.q.audit.write(
            session,
            Events.OIDC_CLIENT,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"action": "deleted"},
        )
        realm_id = client.realm_id
        await session.commit()
        # An app's own pool goes with it, people included (they could not be used anywhere else).
        # A group stays: its other apps and its people are still there.
        realm = await session.get(Realm, realm_id)
        if realm is not None and realm.kind == "standalone":
            ids = list(
                (await session.execute(select(User.id).where(User.realm_id == realm_id))).scalars()
            )
            for user_id in ids:
                await self.q.privacy.delete_user(session, user_id, actor=actor, ctx=ctx)
            await session.delete(realm)
            await session.commit()

    # ---- discovery ----

    @staticmethod
    def issuer_for(base: str, realm_id: uuid.UUID) -> str:
        """The issuer of one pool's tokens: each pool is its own issuer with its own key set, so an
        app configures its pool's address and a token of another pool cannot pass as its own."""
        return base if realm_id == INSTANCE_REALM_ID else f"{base}/realms/{realm_id}"

    def discovery(self, issuer: str, endpoints: dict[str, str]) -> dict[str, Any]:
        self._require_enabled()
        return {
            "issuer": issuer,
            **endpoints,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": list(SCOPES),
            "code_challenge_methods_supported": ["S256"],
            "acr_values_supported": ["aal1", "aal2"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
                "none",
            ],
            "claims_supported": [
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "sid",
                "acr",
                "amr",
                "email",
                "email_verified",
                "name",
                "roles",
            ],
            "backchannel_logout_supported": True,
            "backchannel_logout_session_supported": True,
        }

    # ---- authorize ----

    async def authorize(
        self,
        session: AsyncSession,
        params: dict[str, str],
        who: tuple[User, AuthSession] | None,
    ) -> AuthorizeResult:
        """Handle the browser's visit to the authorization endpoint. A problem with the client or
        redirect address is shown, never redirected (it could point anywhere); every other problem
        goes back to the client as `error=` on its registered redirect address."""
        self._require_enabled()
        client = await self._client(session, params.get("client_id", ""))
        redirect_uri = params.get("redirect_uri", "")
        if client is None or not client.enabled:
            return AuthorizeResult("error", error=OidcError("invalid_client", "unknown client"))
        if redirect_uri not in client.redirect_uris:
            return AuthorizeResult(
                "error", error=OidcError("invalid_request", "redirect_uri is not registered")
            )
        state = params.get("state")

        def back(error: str, description: str = "") -> AuthorizeResult:
            query = {"error": error, "error_description": description}
            if state:
                query["state"] = state
            sep = "&" if "?" in redirect_uri else "?"
            return AuthorizeResult("redirect", f"{redirect_uri}{sep}{urlencode(query)}")

        if len(state or "") > 255 or len(params.get("nonce") or "") > 255:
            state = None  # not echoed back: it is the oversize part
            return back("invalid_request", "state and nonce are limited to 255 characters")
        if params.get("response_type") != "code":
            return back("unsupported_response_type")
        challenge = params.get("code_challenge", "")
        if params.get("code_challenge_method") != "S256" or not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", challenge
        ):
            return back("invalid_request", "PKCE with S256 is required")
        scope = params.get("scope", "").split()
        if "openid" not in scope or not set(scope) <= set(client.scopes):
            return back("invalid_scope")
        if who is None:
            if params.get("prompt") == "none":
                return back("login_required")
            return AuthorizeResult("login")
        user, sess = who
        if user.realm_id != client.realm_id:
            # signed in, but as someone from another pool: sign in as one of this app's people
            if params.get("prompt") == "none":
                return back("login_required")
            return AuthorizeResult("login")
        # The project's own choices (two-step verification, which single sign-on providers it takes)
        problem = await self.q.projects.check_sign_in(
            session, client, user, sess.auth_method, sess.proofs
        )
        if problem == "two_step_required" and params.get("prompt") != "none":
            return AuthorizeResult("enroll")
        if problem == "aal2_required" and params.get("prompt") != "none":
            return AuthorizeResult("upgrade")
        if problem:
            return back("access_denied", problem)
        ring = await self.q.keys.ring(session, user.realm_id)
        code = self.q.keys.issue(
            ring,
            sub=str(user.id),
            typ="oidc_code",
            ttl=self.q.config.oidc_code_ttl,
            claims={
                "cid": client.client_id,
                "ru": redirect_uri,
                "sc": scope,
                "nonce": params.get("nonce"),
                "cc": challenge,
                "sid": str(sess.id),
                "at": int(sess.created_at.timestamp()),
                "aal": 2 if client.client_id in (sess.proofs or []) else sess.aal,
                "am": sess.auth_method,
                "pf": client.client_id in (sess.proofs or []),
            },
        )
        query = {"code": code}
        if state:
            query["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return AuthorizeResult("redirect", f"{redirect_uri}{sep}{urlencode(query)}")

    # ---- token ----

    async def _authenticate_client(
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
        """The token endpoint: trade a code (and the PKCE verifier) for an ID token."""
        self._require_enabled()
        q = self.q
        client_id = basic[0] if basic else form.get("client_id", "")
        secret = basic[1] if basic else form.get("client_secret")
        if form.get("grant_type") != "authorization_code":
            raise OidcError("unsupported_grant_type")
        try:
            client = await self._authenticate_client(session, client_id, secret)
        except OidcError as exc:
            raise await self._fail(session, "client_authentication", client_id, ctx, exc) from None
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
        if bad is not None:
            raise await self._fail(session, bad, client_id, ctx, OidcError("invalid_grant"))
        user = await session.get(User, uuid.UUID(claims["sub"]))
        sess = await session.get(AuthSession, uuid.UUID(claims["sid"]))
        if user is None or user.status != "active" or sess is None or sess.revoked_at is not None:
            raise await self._fail(
                session, "session_gone", client_id, ctx, OidcError("invalid_grant")
            )

        now = int(q.clock().timestamp())
        scope: list[str] = claims["sc"]
        issuer = self.issuer_for(issuer, user.realm_id)
        id_claims: dict[str, Any] = {
            "iss": issuer,
            "sub": str(user.id),
            "aud": client.client_id,
            "iat": now,
            "exp": now + q.config.oidc_id_token_ttl,
            "auth_time": claims["at"],
            "sid": claims["sid"],
            "acr": acr_for(int(claims.get("aal", 1))),
            "amr": amr_for(str(claims.get("am", "password")), int(claims.get("aal", 1))),
        }
        if claims.get("pf") and "otp" not in id_claims["amr"]:
            id_claims["amr"] = [*id_claims["amr"], "otp"]  # this project's own authenticator
        if claims.get("nonce"):
            id_claims["nonce"] = claims["nonce"]
        if "email" in scope:
            id_claims.update(email=user.email, email_verified=user.email_verified)
        if "profile" in scope and user.display_name:
            id_claims["name"] = user.display_name
        if "roles" in scope:
            id_claims["roles"] = await self._roles_in(session, user.id, client.client_id)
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
                "iss": issuer,
                "sid": claims["sid"],  # lets userinfo notice a revoked session
            },
        )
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
            details={"scope": scope},
        )
        await session.commit()
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 600,
            "id_token": id_token,
            "scope": " ".join(scope),
        }

    async def _roles_in(
        self, session: AsyncSession, user_id: uuid.UUID, client_id: str
    ) -> list[dict[str, str]]:
        """Only the roles the person holds in this project. What they hold elsewhere is not the
        project's business, so it is never put in its tokens."""
        return [
            {"role": a.role, "scope_type": a.scope_type, "scope_id": a.scope_id}
            for a in await self.q.rbac.list_assignments(
                session, user_id=user_id, scope=Scope("project", client_id)
            )
        ]

    def _sign(self, ring: Any, claims: dict[str, Any]) -> str:
        import jwt

        return jwt.encode(
            claims, ring.keys[ring.active], algorithm="EdDSA", headers={"kid": ring.active}
        )

    # ---- userinfo ----

    async def userinfo(self, session: AsyncSession, access_token: str) -> dict[str, Any]:
        self._require_enabled()
        claims = await self.q.keys.verify(session, access_token, typ="oidc_access")
        user = await session.get(User, uuid.UUID(claims["sub"]))
        if user is None or user.status != "active":
            raise InvalidToken()
        # the token outlives neither the sign-in it came from nor the person's place in the project
        if claims.get("sid"):
            sess = await session.get(AuthSession, uuid.UUID(claims["sid"]))
            if sess is None or sess.revoked_at is not None:
                raise InvalidToken()
        client = await self._client(session, str(claims.get("aud", "")))
        if client is None or not client.enabled:
            raise InvalidToken()
        if (await self.q.projects.policy_of(session, client))["access"] == "members" and not (
            await self.q.projects.is_member(session, user.id, client.client_id)
        ):
            raise InvalidToken()
        scope = str(claims.get("scope", "")).split()
        out: dict[str, Any] = {"sub": str(user.id)}
        if "email" in scope:
            out.update(email=user.email, email_verified=user.email_verified)
        if "profile" in scope and user.display_name:
            out["name"] = user.display_name
        if "roles" in scope:
            out["roles"] = await self._roles_in(session, user.id, str(claims.get("aud", "")))
        return out

    # ---- telling clients about a logout here ----

    async def _on_session_revoked(
        self, session_ids: list[uuid.UUID], user_id: uuid.UUID, reason: str
    ) -> None:
        """A session ended here (the revocation is already saved): tell every product that signed
        in through it, in the background and as best effort, so a slow product never holds up
        the request. The task is kept referenced until it ends; `wait_for_logout_notices` lets
        a test or a shutdown wait for it."""
        if not self.enabled() or self.q.session_factory is None:
            return
        task = asyncio.create_task(self._deliver_logout_notices(session_ids, user_id, reason))
        self._notices.add(task)
        task.add_done_callback(self._notices.discard)

    async def wait_for_logout_notices(self) -> None:
        """Wait until every logout notice started so far has been tried."""
        while self._notices:
            await asyncio.gather(*list(self._notices), return_exceptions=True)

    async def _deliver_logout_notices(
        self, session_ids: list[uuid.UUID], user_id: uuid.UUID, reason: str
    ) -> None:
        try:
            await self._send_logout_notices(session_ids, user_id, reason)
        except Exception:
            log.exception("back-channel logout delivery failed")

    async def _send_logout_notices(
        self, session_ids: list[uuid.UUID], user_id: uuid.UUID, reason: str
    ) -> None:
        assert self.q.session_factory is not None
        async with self.q.session_factory() as session:
            rows = (
                await session.execute(
                    select(OidcGrant, OidcClient)
                    .join(OidcClient, OidcClient.client_id == OidcGrant.client_id)
                    .where(
                        OidcGrant.session_id.in_(session_ids),
                        OidcClient.backchannel_logout_uri.is_not(None),
                    )
                )
            ).all()
            if not rows:
                return
            now = int(self.q.clock().timestamp())
            rings = {
                realm_id: await self.q.keys.ring(session, realm_id)
                for realm_id in {client.realm_id for _, client in rows}
            }  # each app's logout token is signed by its own pool's key
            tokens = [
                self._sign(
                    rings[client.realm_id],
                    {
                        "iss": self.issuer_for(self.q.oidc_issuer, client.realm_id),
                        "aud": client.client_id,
                        "iat": now,
                        "jti": uuid.uuid4().hex,
                        "sub": str(user_id),
                        "sid": str(grant.session_id),
                        "events": {BACKCHANNEL_EVENT: {}},
                    },
                )
                for grant, client in rows
            ]
            # all clients at once, so one that is down costs the timeout once, not once each
            sent = await asyncio.gather(
                *(
                    self._send_logout(client.backchannel_logout_uri or "", token)
                    for (_, client), token in zip(rows, tokens, strict=True)
                )
            )
            for (_, client), ok in zip(rows, sent, strict=True):
                self.q.audit.write(
                    session,
                    Events.OIDC_LOGOUT_SENT,
                    outcome="success" if ok else "failure",
                    realm_id=client.realm_id,
                    target_type="oidc_client",
                    target_id=client.client_id,
                    details={"reason": reason},
                )
            await session.commit()

    async def _send_logout(self, url: str, token: str) -> bool:
        try:
            host = urlsplit(url).hostname or ""
            addresses = await ensure_public_host(
                host, allow_private=self.q.config.allow_private_webhooks
            )
            target, headers, extensions = url, {}, {}
            if not self.q.oidc_http:  # an injected client is the caller's own transport
                target, headers, extensions = pin_address(url, addresses)
            client = (
                self.q.oidc_http()
                if self.q.oidc_http
                else httpx.AsyncClient(timeout=5.0, follow_redirects=False)
            )
            try:
                response = await client.post(
                    target,
                    data={"logout_token": token},
                    headers=headers,
                    timeout=5.0,
                    follow_redirects=False,
                    extensions=extensions,
                )
            finally:
                await client.aclose()
            return response.status_code == 200
        except Exception:  # noqa: BLE001  (a client that is down must never block a logout)
            return False
