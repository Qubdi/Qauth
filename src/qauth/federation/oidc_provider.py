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
import re
import uuid
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_CONTEXT, Actor, Events
from ..batching import release_connection
from ..config import RequestContext
from ..errors import AuthError, InvalidToken
from ..models import (
    INSTANCE_REALM_ID,
    AuthSession,
    OidcClient,
    OidcGrant,
    OidcRefreshToken,
    User,
)
from ..operations.sinks import ensure_public_host, pin_address, post_capped
from ..tokens import hash_token

if TYPE_CHECKING:
    from ..app import Qauth
from .oidc_provider_clients import ClientsMixin
from .oidc_provider_common import (
    BACKCHANNEL_EVENT,
    FRESH_SIGN_IN_SECONDS,
    ID_HINT_MAX_AGE,
    RETIRED_SCOPES,
    SCOPES,
    AuthorizeResult,
    OidcError,
    log,
)
from .oidc_provider_token import TokenMixin


class OidcProvider(ClientsMixin, TokenMixin):
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self._notices: set[asyncio.Task[None]] = set()
        q.events.on("session.revoked", self._on_session_revoked)

    def enabled(self) -> bool:
        return self.q.config.oidc_provider_enabled

    def _require_enabled(self) -> None:
        if not self.enabled():
            raise AuthError("not_available", status=404)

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
        # SEC-432: the same rule `current_principal` applies to the API: someone who still owes a
        # new password or an MFA enrollment gets no code until that is done
        if user.must_change_password:
            return back("access_denied", "must_change_password")
        if await self.q.accounts.mfa_enrollment_required(session, user):
            return back("access_denied", "mfa_enrollment_required")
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
            claims = await self.q.keys.verify(
                session, token, typ="oidc_access", issuer_base=self.q.oidc_issuer
            )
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
            raise OidcError(
                "invalid_request", "id_token_hint is not an ID token of this issuer"
            )  # SEC-168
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
        claims = await self.q.keys.verify(
            session, access_token, typ="oidc_access", issuer_base=self.q.oidc_issuer
        )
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
        except Exception:  # noqa: BLE001  (logged: a failed notice must not break the logout)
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
