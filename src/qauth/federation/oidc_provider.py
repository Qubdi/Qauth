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

import asyncio
import base64
import hashlib
import hmac
import logging
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import httpx
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..batching import release_connection
from ..config import RequestContext
from ..errors import AuthError, Conflict, InvalidToken, NotFound
from ..invalidation import ORIGINS
from ..models import (
    INSTANCE_REALM_ID,
    AppEvent,
    AuthSession,
    InstanceSetting,
    Invitation,
    OidcClient,
    OidcGrant,
    OidcRefreshToken,
    ProjectMember,
    ProjectMfa,
    Realm,
    User,
)
from ..operations.sinks import ensure_public_host, pin_address, post_capped
from ..security.assurance import acr_for, amr_for
from ..tenancy.app_events import check_uri
from ..tokens import hash_token, new_opaque_token

if TYPE_CHECKING:
    from ..app import Qauth

log = logging.getLogger(__name__)
SCOPES = ("openid", "profile", "email", "offline_access")
INLINE_ERASE_LIMIT = 50  # an app deleted with more people than this has its pool erased by housekeeping
ERASE_BATCH = 50  # people erased per pool per housekeeping pass
ERASE_PREFIX = "pool-erase:"  # InstanceSetting key prefix of a queued pool erasure
RETIRED_SCOPES = ("roles",)  # an app keeps its own roles; asking for the scope is ignored
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
_VERIFIER = re.compile(r"[A-Za-z0-9\-._~]{43,128}")
ID_HINT_MAX_AGE = 86400  # an ID token is a good id_token_hint for a day
FRESH_SIGN_IN_SECONDS = 60  # a sign-in this young satisfies max_age and prompt=login (see authorize)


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
        post_logout_redirect_uris: list[str] | None = None,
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
        granted = [x for x in (scopes or ["openid", "profile", "email"]) if x not in RETIRED_SCOPES]
        if "openid" not in granted or not set(granted) <= set(SCOPES):
            raise AuthError("invalid_scope", status=422)
        if backchannel_logout_uri is not None:
            if not valid_redirect_uri(backchannel_logout_uri):
                raise AuthError("invalid_logout_uri", status=422)
            host = urlsplit(backchannel_logout_uri).hostname or ""
            await ensure_public_host(host, allow_private=self.q.config.allow_private_webhooks)
        logout_to = list(post_logout_redirect_uris or [])
        if len(logout_to) > 10 or not all(valid_redirect_uri(u) for u in logout_to):
            raise AuthError("invalid_redirect_uri", status=422)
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
            post_logout_redirect_uris=logout_to,
            lifecycle_uri=lifecycle_uri or None,
            enabled=True,
            created_at=self.q.clock(),
        )
        if realm_id is None:
            # the defaults for new apps are copied into an app with its own people: changing them
            # later leaves it alone (an app that joins a group follows the group's choices)
            client.policy = {"mfa": (await self.q.projects.defaults(session))["mfa"]}
        session.add(client)
        self.q.audit.write(
            session,
            Events.OIDC_CLIENT,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client.client_id,
            details={"name": client.name, "action": "created", "public": public},
            realm_id=client.realm_id,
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
        post_logout_redirect_uris: list[str] | None = None,
        scopes: list[str] | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> tuple[OidcClient, str | None]:
        """`lifecycle_uri`: an address to set it to, "" to stop sending events, None to leave it."""
        client = await self._client(session, client_id, lock=True)
        if client is None:
            raise NotFound("client_not_found")
        secret = None
        before = {"redirect_uris": list(client.redirect_uris or []), "scopes": list(client.scopes or [])}
        if redirect_uris is not None:
            if (
                not redirect_uris
                or len(redirect_uris) > 10
                or not all(valid_redirect_uri(u) for u in redirect_uris)
            ):
                raise AuthError("invalid_redirect_uri", status=422)
            client.redirect_uris = list(redirect_uris)
        if post_logout_redirect_uris is not None:
            if len(post_logout_redirect_uris) > 10 or not all(
                valid_redirect_uri(u) for u in post_logout_redirect_uris
            ):
                raise AuthError("invalid_redirect_uri", status=422)
            client.post_logout_redirect_uris = list(post_logout_redirect_uris)
        if scopes is not None:
            granted = [x for x in scopes if x not in RETIRED_SCOPES]
            if "openid" not in granted or not set(granted) <= set(SCOPES):
                raise AuthError("invalid_scope", status=422)
            client.scopes = granted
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
                "redirect_uris": list(client.redirect_uris or []),
                "scopes": list(client.scopes or []),
                "previous": before,
            },
            realm_id=client.realm_id,
        )
        await session.commit()
        await self.q.invalidation.announce(ORIGINS)  # an app turned on or off changes who may call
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
        await session.execute(
            delete(OidcRefreshToken).where(OidcRefreshToken.client_id == client_id)
        )
        await session.execute(delete(ProjectMember).where(ProjectMember.client_id == client_id))
        await session.execute(delete(ProjectMfa).where(ProjectMfa.client_id == client_id))
        await session.execute(delete(AppEvent).where(AppEvent.client_id == client_id))
        realm_id = client.realm_id
        # An app's own pool goes with it, people included (they could not be used anywhere else).
        # A group stays: its other apps and its people are still there. The people are erased
        # first, each in its own commit and while the app still exists, so a failure leaves a
        # app that can be deleted again instead of people nobody can reach (DB-032).
        realm = await session.get(Realm, realm_id)
        standalone = realm is not None and realm.kind == "standalone"
        queued = False
        if standalone:
            await session.commit()
            # SRV-119: a small pool is erased right here. A large one is queued (a marker row in
            # the settings table, no schema change) and the housekeeping job erases its people in
            # batches, so the request does not run thousands of deletions.
            ids = list(
                (
                    await session.execute(
                        select(User.id).where(User.realm_id == realm_id).limit(INLINE_ERASE_LIMIT + 1)
                    )
                ).scalars()
            )
            queued = len(ids) > INLINE_ERASE_LIMIT
            if not queued:
                for user_id in ids:
                    await self.q.privacy.delete_user(session, user_id, actor=actor, ctx=ctx)
            client = await self._client(session, client_id, lock=True)
            if client is None:  # deleted by someone else meanwhile
                return
            await session.execute(delete(AppEvent).where(AppEvent.client_id == client_id))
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
            realm_id=client.realm_id,  # SEC-331: the pool's own log shows it
        )
        if standalone and realm is not None:
            if queued:
                session.add(InstanceSetting(key=ERASE_PREFIX + str(realm_id), value={"queued": True}))
            else:
                await self.q.realms.erase_pool_rows(session, realm_id)
                await session.flush()
                await session.delete(realm)
        await session.commit()
        await self.q.invalidation.announce(ORIGINS)

    async def erase_queued_pools(self, session: AsyncSession, *, batch: int = ERASE_BATCH) -> int:
        """Housekeeping for SRV-119: erase up to `batch` people from each queued pool; a pool that
        is empty afterwards is removed with its marker. Returns how many people were erased."""
        erased = 0
        markers = (
            await session.execute(
                select(InstanceSetting.key).where(InstanceSetting.key.like(ERASE_PREFIX + "%"))
            )
        ).scalars().all()
        for key in markers:
            try:
                realm_id = uuid.UUID(key[len(ERASE_PREFIX):])
            except ValueError:
                continue
            ids = list(
                (
                    await session.execute(
                        select(User.id).where(User.realm_id == realm_id).limit(batch)
                    )
                ).scalars()
            )
            for user_id in ids:
                try:
                    await self.q.privacy.delete_user(session, user_id)
                except NotFound:
                    continue
                erased += 1
            if len(ids) < batch:  # that was the last of them
                await self.q.realms.erase_pool_rows(session, realm_id)
                await session.flush()
                realm = await session.get(Realm, realm_id)
                if realm is not None:
                    await session.delete(realm)
                await session.execute(delete(InstanceSetting).where(InstanceSetting.key == key))
            await session.commit()
        return erased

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
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": list(SCOPES),
            "response_modes_supported": ["query"],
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
            ],
            "backchannel_logout_supported": True,
            "backchannel_logout_session_supported": True,
            "revocation_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
                "none",
            ],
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
        scope = [x for x in params.get("scope", "").split() if x not in RETIRED_SCOPES]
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
        # SEC-175: `max_age` and `prompt=login` ask for a sign-in that is recent. The sign-in's age
        # is its creation (the `auth_time` claim). A sign-in younger than FRESH_SIGN_IN_SECONDS
        # always counts as recent, so the person who has just signed in again is not sent round in
        # a circle (the browser comes straight back to this request).
        prompts = (params.get("prompt") or "").split()
        wanted_age: int | None = 0 if "login" in prompts else None
        if params.get("max_age"):
            if not re.fullmatch(r"[0-9]{1,9}", params["max_age"]):
                return back("invalid_request", "max_age must be a number of seconds")
            given = int(params["max_age"])
            wanted_age = given if wanted_age is None else min(wanted_age, given)
        if wanted_age is not None:
            age = self.q.clock().timestamp() - sess.created_at.timestamp()
            if age > max(wanted_age, FRESH_SIGN_IN_SECONDS):
                if "none" in prompts:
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
        if problem in ("two_step_required", "aal2_required"):
            return back("interaction_required", problem)  # prompt=none: the person must act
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
        self,
        session: AsyncSession,
        client_id: str,
        secret: str | None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> OidcClient:
        q, cfg = self.q, self.q.config
        key = f"oidc:client:{q.keyed.hash(client_id)}:{q.keyed.hash(ctx.ip_key)}"
        if await q.stores.throttle.check(session, key, q.clock()) is not None:
            raise OidcError("invalid_client", status=401)  # too many wrong secrets from this address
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
            return await self._fail(session, reason, client.client_id, ctx, OidcError("invalid_grant"))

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

    # ---- revoking a refresh token (RFC 7009) ----

    async def revoke(
        self,
        session: AsyncSession,
        form: dict[str, str],
        *,
        basic: tuple[str, str] | None = None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """An app withdraws one of its refresh tokens, and with it everything it holds for that
        sign-in. Answers nothing (success) for a token it does not know. An access token cannot be
        withdrawn on its own: it expires within ten minutes (`unsupported_token_type`)."""
        self._require_enabled()
        client_id = basic[0] if basic else form.get("client_id", "")
        secret = basic[1] if basic else form.get("client_secret")
        try:
            client = await self._authenticate_client(session, client_id, secret, ctx)
        except OidcError as exc:
            raise await self._fail(session, "client_authentication", client_id, ctx, exc) from None
        token = form.get("token", "")
        if not token:
            raise OidcError("invalid_request", "token is required")
        row = (
            await session.execute(
                select(OidcRefreshToken).where(OidcRefreshToken.token_hash == hash_token(token))
            )
        ).scalar_one_or_none()
        if row is not None:
            if row.client_id == client.client_id:
                await session.execute(
                    delete(OidcRefreshToken).where(
                        OidcRefreshToken.session_id == row.session_id,
                        OidcRefreshToken.client_id == client.client_id,
                    )
                )
                self.q.audit.write(
                    session,
                    Events.OIDC_REVOKED,
                    ctx=ctx,
                    realm_id=client.realm_id,
                    target_type="oidc_client",
                    target_id=client.client_id,
                )
                await session.commit()
            return
        try:
            claims = await self.q.keys.verify(session, token, typ="oidc_access", issuer_base=self.q.oidc_issuer)
        except InvalidToken:
            return  # not a token of ours: nothing to do, and nothing is said about it
        if claims.get("aud") == client.client_id:
            raise OidcError("unsupported_token_type", "an access token expires in ten minutes")

    # ---- ending the session from the app (RP-initiated logout) ----

    async def end_session(
        self,
        session: AsyncSession,
        params: dict[str, str],
        *,
        browser: tuple[User, AuthSession] | None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> str | None:
        """An app sends the browser here to sign the person out (`id_token_hint` is required: it
        proves which app and which sign-in, so nobody can be signed out by a link). Ends that
        sign-in, and the browser's own if it is the same person, which tells every app that
        signed in through them. Returns where to send the browser next (the app's registered
        `post_logout_redirect_uri` with `state`), or None for QAuth's own sign-in page."""
        self._require_enabled()
        import jwt

        hint = params.get("id_token_hint", "")
        if not hint:
            raise OidcError("invalid_request", "id_token_hint is required")
        try:
            unverified = jwt.decode(hint, options={"verify_signature": False})
            kid = jwt.get_unverified_header(hint).get("kid", "")
            client = await self._client(session, str(unverified.get("aud", "")))
            if client is None or not client.enabled:
                raise OidcError("invalid_request", "unknown client")
            ring = await self.q.keys.ring(session, client.realm_id)
            if kid not in ring.keys:
                raise OidcError("invalid_request", "id_token_hint is not ours")
            claims = jwt.decode(
                hint,
                ring.keys[kid].public_key(),
                algorithms=["EdDSA"],
                audience=client.client_id,
                # a token that has expired still says who it was (for a day, checked below)
                options={"verify_exp": False, "verify_iat": False, "verify_nbf": False},
            )
        except (jwt.PyJWTError, ValueError):
            raise OidcError("invalid_request", "id_token_hint is not valid") from None
        if "typ" in claims:  # an access or logout token of ours is not an ID token
            raise OidcError("invalid_request", "id_token_hint is not an ID token")
        if claims.get("iss") != self.issuer_for(self.q.oidc_issuer, client.realm_id):
            raise OidcError("invalid_request", "id_token_hint is not an ID token of this issuer")  # SEC-168
        issued = claims.get("iat")
        if not isinstance(issued, int) or self.q.clock().timestamp() - issued > ID_HINT_MAX_AGE:
            raise OidcError("invalid_request", "id_token_hint is too old")
        if params.get("client_id") and params["client_id"] != client.client_id:
            raise OidcError("invalid_request", "client_id does not match id_token_hint")
        target = params.get("post_logout_redirect_uri")
        if target and target not in (client.post_logout_redirect_uris or []):
            raise OidcError("invalid_request", "post_logout_redirect_uri is not registered")
        sub = str(claims.get("sub", ""))
        ending: list[uuid.UUID] = []
        sid = claims.get("sid")
        user_id = uuid.UUID(sub)
        if sid:
            sess = await session.get(AuthSession, uuid.UUID(str(sid)))
            if sess is not None and sess.user_id == user_id and sess.revoked_at is None:
                ending.append(sess.id)
        if browser is not None and browser[0].id == user_id and browser[1].id not in ending:
            ending.append(browser[1].id)
        if ending:
            await self.q.sessions._revoke(
                session,
                ending,
                user_id,
                "oidc_logout",
                ctx,
                Actor("user", str(user_id), "", realm_id=str(client.realm_id)),
            )
        if not target:
            return None
        if params.get("state"):
            sep = "&" if "?" in target else "?"
            target = f"{target}{sep}{urlencode({'state': params['state']})}"
        return target

    def _sign(self, ring: Any, claims: dict[str, Any]) -> str:
        import jwt

        return jwt.encode(
            claims, ring.keys[ring.active], algorithm="EdDSA", headers={"kid": ring.active}
        )

    # ---- userinfo ----

    async def userinfo(self, session: AsyncSession, access_token: str) -> dict[str, Any]:
        self._require_enabled()
        claims = await self.q.keys.verify(session, access_token, typ="oidc_access", issuer_base=self.q.oidc_issuer)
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
        if await self.q.projects.members_only(session, client) and not (
            await self.q.projects.is_member(session, user.id, client.client_id)
        ):
            raise InvalidToken()
        scope = str(claims.get("scope", "")).split()
        out: dict[str, Any] = {"sub": str(user.id)}
        if "email" in scope:
            out.update(email=user.email, email_verified=user.email_verified)
        if "profile" in scope and user.display_name:
            out["name"] = user.display_name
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
            # DB-063: read what is needed, give the connection back, send, then reopen to audit
            await release_connection(session)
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
                status = await post_capped(
                    client,
                    target,
                    data={"logout_token": token},
                    headers=headers,
                    timeout=5.0,  # in all, and at most 64 KiB of the answer is read (SEC-176)
                    follow_redirects=False,
                    extensions=extensions,
                )
            finally:
                await client.aclose()
            return 200 <= status < 300
        except Exception:  # noqa: BLE001  (a client that is down must never block a logout)
            return False
