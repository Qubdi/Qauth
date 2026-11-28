# SPDX-License-Identifier: Apache-2.0
"""OpenID Connect sign-in (authorization code flow with PKCE) and back-channel logout.

qauth is the OIDC *client*: a person signs in at a company identity provider (Keycloak, Okta, Entra,
Google, ...). It stays invite-only: a login succeeds only for an existing account (linked by the
IdP's subject, or by a verified email) or while redeeming a valid invitation. SSO accounts have no
password, and the IdP owns their second factor.

Every check below is explicit on purpose: `state` bound to the browser, `nonce`, PKCE, issuer,
audience, an algorithm whitelist (never `none` or HMAC), signature by the IdP's published key, and
expiry. Any failure gives the caller the same generic error, and the reason goes to the audit log.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlencode

import httpx
import jwt
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_CONTEXT, Actor, Events, realm_of
from ..batching import release_connection
from ..config import RequestContext
from ..errors import AuthError, Forbidden, InvalidToken, NotFound
from ..keys import _b64
from ..models import (
    INSTANCE_REALM_ID,
    AuthIdentity,
    AuthSession,
    Invitation,
    RoleAssignment,
    SsoProvider,
    User,
)
from ..principal import Principal
from ..tokens import hash_token
from .sso_common import (
    SsoFailed,
    SsoNotInvited,
    SsoResult,
    _origin,
    safe_next,
)

if TYPE_CHECKING:
    from ..app import Qauth


class SigninMixin:
    """SsoService: signin (split out of sso.py, REPO-031)."""

    if TYPE_CHECKING:  # what SsoService (the class this is mixed into) provides
        q: Qauth

        async def _is_pool_admin(self, session: AsyncSession, user: User) -> bool: ...
        async def _provider(
            self,
            session: AsyncSession,
            slug: str,
            *,
            require_enabled: bool = True,
            lock: bool = False,
            realm_id: uuid.UUID | None = None,
        ) -> SsoProvider: ...
        async def _json_request(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]: ...
        async def discovery(
            self, provider: SsoProvider, *, fresh: bool = False
        ) -> dict[str, Any]: ...
        async def _verify_jwt(
            self, provider: SsoProvider, token: str, *, require: list[str]
        ) -> dict[str, Any]: ...
        def _redirect_uri(self, slug: str) -> str: ...

    # ---- sign in ----

    async def begin_link(
        self,
        session: AsyncSession,
        principal: Principal,
        slug: str,
        *,
        next_path: str | None = None,
    ) -> tuple[str, str]:
        """Attach this provider to the signed-in account (it must be freshly stepped up). The
        person signs in again at the provider; coming back links that identity. This is how an
        administrator, who is never linked by email, gets an SSO login."""
        if principal.kind != "user" or principal.session_id is None:
            raise Forbidden("link_needs_user_session")
        self.q.stepup.require(principal)
        await self._provider(session, slug, realm_id=principal.realm_id)  # their own pool's
        url, cookie = await self._begin(
            session,
            slug,
            purpose="link",
            invite=None,
            next_path=next_path,
            user_id=principal.user_id,
            reauth=True,
            session_id=principal.session_id,
        )
        provider = await self._provider(session, slug)
        if _origin(url) != _origin(provider.issuer):
            raise SsoFailed()
        return url, cookie

    async def _begin(
        self,
        session: AsyncSession,
        slug: str,
        *,
        purpose: str,
        invite: str | None,
        next_path: str | None,
        user_id: uuid.UUID | None,
        reauth: bool,
        session_id: uuid.UUID | None = None,
    ) -> tuple[str, str]:
        provider = await self._provider(session, slug)
        await release_connection(session)  # DB-062: no pooled connection held through the IdP call
        try:
            doc = await self.discovery(provider)
        except Exception as exc:
            raise SsoFailed() from exc
        state, nonce, verifier = (
            secrets.token_urlsafe(24),
            secrets.token_urlsafe(24),
            secrets.token_urlsafe(48),
        )
        ring = await self.q.keys.ring(session)
        cookie = self.q.keys.issue(
            ring,
            sub=slug,
            typ="sso",
            ttl=600,
            claims={
                "st": state,
                "nonce": nonce,
                "cv": verifier,
                "inv": invite,
                "next": safe_next(next_path),
                "purpose": purpose,
                "uid": str(user_id) if user_id else None,
                "sid": str(session_id) if session_id else None,
            },
        )
        params = {
            "response_type": "code",
            "client_id": provider.client_id,
            "redirect_uri": self._redirect_uri(slug),
            "scope": provider.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest()),
            "code_challenge_method": "S256",
        }
        if reauth:
            params.update({"max_age": "0", "prompt": "login"})
        return doc["authorization_endpoint"] + "?" + urlencode(params), cookie

    async def begin_login(
        self,
        session: AsyncSession,
        slug: str,
        *,
        invite: str | None = None,
        next_path: str | None = None,
    ) -> tuple[str, str]:
        """Returns (URL to send the browser to, signed cookie value to set)."""
        return await self._begin(
            session,
            slug,
            purpose="login",
            invite=invite,
            next_path=next_path,
            user_id=None,
            reauth=False,
        )

    async def begin_step_up(
        self,
        session: AsyncSession,
        principal: Principal,
        slug: str,
        *,
        next_path: str | None = None,
    ) -> tuple[str, str]:
        """Re-authenticate an SSO user at the IdP (they have no password to re-enter)."""
        if principal.kind != "user" or principal.session_id is None:
            raise Forbidden("step_up_not_available_for_tokens")
        await self._provider(session, slug, realm_id=principal.realm_id)  # their own pool's
        url, cookie = await self._begin(
            session,
            slug,
            purpose="step_up",
            invite=None,
            next_path=next_path,
            user_id=principal.user_id,
            reauth=True,
            session_id=principal.session_id,
        )
        # The browser is sent to this address by the UI: it must be on the origin the provider
        # was registered with, whatever the discovery document says.
        provider = await self._provider(session, slug)
        if _origin(url) != _origin(provider.issuer):
            raise SsoFailed()
        return url, cookie

    async def _fail(
        self,
        session: AsyncSession,
        slug: str,
        reason: str,
        ctx: RequestContext,
        error: AuthError | None = None,
    ) -> AuthError:
        verdict = await self.q.unauthenticated_failure(session, "sso", ctx)
        if verdict is not None:
            pool = (
                await session.execute(select(SsoProvider.realm_id).where(SsoProvider.slug == slug))
            ).scalar_one_or_none()
            self.q.audit.write(
                session,
                Events.SSO_FAILED,
                outcome="failure",
                ctx=ctx,
                realm_id=pool,
                target_type="sso_provider",
                target_id=slug,
                details={
                    "reason": reason if verdict == "record" else "further_failures_not_recorded"
                },
            )
        await session.commit()
        return error or SsoFailed()

    async def handle_callback(
        self,
        session: AsyncSession,
        slug: str,
        *,
        code: str | None,
        state: str | None,
        state_cookie: str | None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> SsoResult:
        q = self.q
        if not code or not state or not state_cookie:
            raise await self._fail(session, slug, "missing_parameters", ctx)
        try:
            saved = await q.keys.verify(session, state_cookie, typ="sso")
        except InvalidToken:
            raise await self._fail(session, slug, "bad_state_cookie", ctx) from None
        if saved["sub"] != slug or not hmac.compare_digest(saved["st"].encode(), state.encode()):
            raise await self._fail(
                session, slug, "state_mismatch", ctx
            )  # login CSRF / wrong browser
        try:
            provider = await self._provider(session, slug)
            # DB-062: the token exchange, the key-set fetch and discovery can take 10 s each; the
            # connection goes back to the pool first and the session reopens when it is next used
            await release_connection(session)
            doc = await self.discovery(provider)
        except (NotFound, ValueError, TypeError, AttributeError, httpx.HTTPError):
            raise await self._fail(session, slug, "provider_unavailable", ctx) from None

        # 1. exchange the code (with the PKCE verifier) for tokens
        try:
            secret = q.box.decrypt(provider.client_secret_enc)
            form = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self._redirect_uri(slug),
                "client_id": provider.client_id,
                "code_verifier": saved["cv"],
            }
            methods = doc.get("token_endpoint_auth_methods_supported")
            extra: dict[str, Any] = {}
            if (
                isinstance(methods, list)
                and "client_secret_basic" in methods
                and ("client_secret_post" not in methods)
            ):  # the provider only takes the secret in an Authorization header
                extra["auth"] = httpx.BasicAuth(
                    quote(provider.client_id, safe=""), quote(secret, safe="")
                )
            else:
                form["client_secret"] = secret
            token_doc = await self._json_request("POST", doc["token_endpoint"], data=form, **extra)
            id_token = token_doc.get("id_token")
        except (httpx.HTTPError, ValueError, TypeError, AttributeError):
            raise await self._fail(session, slug, "token_exchange_failed", ctx) from None
        if not isinstance(id_token, str):
            raise await self._fail(session, slug, "no_id_token", ctx)

        # 2. check the ID token
        try:
            claims = await self._verify_jwt(
                provider, id_token, require=["exp", "iat", "sub", "iss", "aud", "nonce"]
            )
        except (jwt.PyJWTError, ValueError, httpx.HTTPError, KeyError, TypeError, AttributeError):
            raise await self._fail(session, slug, "invalid_id_token", ctx) from None
        except SsoFailed:
            raise await self._fail(session, slug, "unknown_signing_key", ctx) from None
        if not hmac.compare_digest(str(claims["nonce"]).encode(), saved["nonce"].encode()):
            raise await self._fail(session, slug, "nonce_mismatch", ctx)
        subject = str(claims["sub"])[:255]
        email_raw = claims.get("email")
        verified = claims.get("email_verified") in (True, "true")
        email = ""
        if isinstance(email_raw, str):
            try:
                from ..identity.accounts import normalize_email

                email = normalize_email(email_raw)
            except AuthError:
                email = ""
        idp_sid = str(claims["sid"])[:255] if claims.get("sid") else None

        if saved["purpose"] == "step_up":
            return await self._finish_step_up(session, provider, saved, subject, claims, ctx)
        if saved["purpose"] == "link":
            return await self._finish_link(session, provider, saved, subject, email, claims, ctx)

        # 3. find the account this identity belongs to (invite-only: never create one freely)
        user = await self._resolve_user(
            session, provider, slug, subject, email, verified, saved.get("inv"), claims, ctx
        )
        if user.status != "active":
            raise await self._fail(session, slug, "user_disabled", ctx)
        user.last_login_at = q.clock()
        pair = await q.sessions.start_session(
            session, user, ctx, method=f"sso:{slug}", idp_sid=idp_sid
        )
        await session.commit()
        return SsoResult("login", safe_next(saved.get("next")), pair)

    async def _domain_ok(self, session: AsyncSession, provider: SsoProvider, email: str) -> bool:
        """An address from a domain the provider accepts. For an app's or group's provider only a
        domain whose ownership was proved counts (see domains.py): a list with none accepts nobody."""
        allowed = await self.q.domains.effective(
            session, provider.realm_id, list(provider.allowed_domains or [])
        )
        if allowed is None:
            # SEC-170: an app's or group's provider with no domains listed accepts nobody; only
            # QAuth's own providers (set up by its administrators) may leave the list empty
            return provider.realm_id == INSTANCE_REALM_ID
        return bool(email) and email.rsplit("@", 1)[-1] in allowed

    async def _resolve_user(
        self,
        session: AsyncSession,
        provider: SsoProvider,
        slug: str,
        subject: str,
        email: str,
        verified: bool,
        invite: str | None,
        claims: dict[str, Any],
        ctx: RequestContext,
    ) -> User:
        q = self.q
        identity = (
            await session.execute(
                select(AuthIdentity).where(
                    AuthIdentity.provider_id == provider.id, AuthIdentity.subject == subject
                )
            )
        ).scalar_one_or_none()
        if identity is not None:
            user = await session.get(User, identity.user_id)
            if user is not None:
                if not await self._domain_ok(session, provider, email or identity.email or ""):
                    raise await self._fail(session, slug, "domain_not_allowed", ctx)
                return user
        # a person who already has an account, and the IdP vouches for their email
        if email and verified and q.config.sso_link_by_email:
            existing = await q.accounts.get_by_email(session, email, provider.realm_id)
            if existing is not None:
                if not await self._domain_ok(session, provider, email):
                    raise await self._fail(session, slug, "domain_not_allowed", ctx)
                # SEC-001: someone may have registered this address first, with a password they
                # know, without ever proving the mailbox; linking would hand them the SSO login
                if existing.self_registered and not existing.email_verified:
                    raise await self._fail(session, slug, "account_email_unverified", ctx)
                # SEC-054: an administrator is never linked by email alone (a provider added by
                # anyone with settings rights could claim any admin's address); link it first from
                # the account's own page while signed in, or with an invitation
                # SEC-436: nor is a person who holds a role (as SCIM provisioning also refuses)
                holds_role = (
                    await session.execute(
                        select(RoleAssignment.id)
                        .where(RoleAssignment.user_id == existing.id)
                        .limit(1)
                    )
                ).first()
                if (
                    existing.is_admin
                    or holds_role is not None
                    or await self._is_pool_admin(session, existing)
                ):  # app admins too
                    raise await self._fail(session, slug, "admin_needs_linked_identity", ctx)
                if existing.status != "active":  # fail before the link is saved, not after
                    raise await self._fail(session, slug, "user_disabled", ctx)
                try:
                    async with session.begin_nested():
                        session.add(
                            AuthIdentity(
                                user_id=existing.id,
                                provider_id=provider.id,
                                subject=subject,
                                email=email,
                                created_at=q.clock(),
                            )
                        )
                        await session.flush()
                except IntegrityError:
                    return existing  # a concurrent callback linked it first: same person
                q.audit.write(
                    session,
                    Events.SSO_LINKED,
                    ctx=ctx,
                    realm_id=provider.realm_id,
                    target_type="user",
                    target_id=str(existing.id),
                    details={"provider": slug, "by": "verified_email"},
                )
                await session.flush()
                return existing
        # a new person with a valid invitation
        if invite and email:
            if not await self._domain_ok(session, provider, email):
                raise await self._fail(session, slug, "domain_not_allowed", ctx)
            # an invitation puts the person in its app's pool: it must be this provider's pool
            project = (
                await session.execute(
                    select(Invitation.project).where(Invitation.token_hash == hash_token(invite))
                )
            ).scalar_one_or_none()
            pool = (
                await q.realms.of_client(session, project) if project else None
            ) or INSTANCE_REALM_ID
            if pool != provider.realm_id:
                raise await self._fail(session, slug, "invitation_other_pool", ctx, SsoNotInvited())
            try:
                return await q.accounts.register(
                    session,
                    token=invite,
                    email=email,
                    password=None,
                    display_name=str(claims.get("name") or "")[:200],
                    ctx=ctx,
                    identity=(provider.id, subject),
                    email_verified=verified,
                )
            except AuthError as exc:
                raise await self._fail(
                    session, slug, f"invitation:{exc.code}", ctx, SsoNotInvited()
                ) from None
        if provider.auto_create:
            return await self._create_on_first_sign_in(
                session, provider, slug, subject, email, verified, claims, ctx
            )
        raise await self._fail(session, slug, "no_account_or_invitation", ctx, SsoNotInvited())

    async def _create_on_first_sign_in(
        self,
        session: AsyncSession,
        provider: SsoProvider,
        slug: str,
        subject: str,
        email: str,
        verified: bool,
        claims: dict[str, Any],
        ctx: RequestContext,
    ) -> User:
        """A new person from a domain the provider is set to accept. Needs an address the provider
        vouches for and a restricted list of domains (for an app or group, proved ones): never
        "anyone". They get no role and no administrator rights, and join the pool's apps like
        someone who signed up themselves."""
        q = self.q
        allowed = await q.domains.effective(
            session, provider.realm_id, list(provider.allowed_domains or [])
        )
        if not allowed or not email or email.rsplit("@", 1)[-1] not in allowed:
            raise await self._fail(
                session, slug, "auto_create_domain_not_allowed", ctx, SsoNotInvited()
            )
        if not verified:
            raise await self._fail(
                session, slug, "auto_create_email_unverified", ctx, SsoNotInvited()
            )
        user = await q.accounts._new_user(
            email,
            None,
            str(claims.get("name") or ""),
            is_admin=False,
            realm_id=provider.realm_id,
        )
        user.email_verified = True
        session.add(user)
        try:
            await session.flush()
        except IntegrityError:  # an account with this address exists and was not linked above
            await session.rollback()
            raise await self._fail(
                session, slug, "auto_create_address_taken", ctx, SsoNotInvited()
            ) from None
        session.add(
            AuthIdentity(
                user_id=user.id,
                provider_id=provider.id,
                subject=subject,
                email=email,
                created_at=q.clock(),
            )
        )
        q.audit.write(
            session,
            Events.REGISTERED,
            actor=Actor("user", str(user.id), user.email, realm_id=realm_of(user)),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
            details={"source": "sso", "provider": slug},
        )
        await q.app_events.enqueue(
            session,
            user,
            "user.created",
            email=user.email,
            **({"name": user.display_name} if user.display_name else {}),
        )
        await q.signup.join_pool_apps(session, user)
        await session.flush()
        return user

    async def _finish_link(
        self,
        session: AsyncSession,
        provider: SsoProvider,
        saved: dict[str, Any],
        subject: str,
        email: str,
        claims: dict[str, Any],
        ctx: RequestContext,
    ) -> SsoResult:
        q = self.q
        slug = provider.slug
        try:
            auth_time = float(claims["auth_time"])
        except (KeyError, TypeError, ValueError):
            raise await self._fail(session, slug, "link_not_fresh", ctx) from None
        if q.clock().timestamp() - auth_time > 120:
            raise await self._fail(session, slug, "link_not_fresh", ctx)
        try:
            uid, began = uuid.UUID(str(saved.get("uid"))), uuid.UUID(str(saved.get("sid")))
        except ValueError:
            raise await self._fail(session, slug, "no_session", ctx) from None
        live = (
            await session.execute(
                select(AuthSession.id).where(
                    AuthSession.id == began,
                    AuthSession.user_id == uid,
                    AuthSession.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        user = await session.get(User, uid)
        if live is None or user is None or user.status != "active":
            raise await self._fail(session, slug, "no_session", ctx)
        if user.realm_id != provider.realm_id:  # a provider links only its own pool's people
            raise await self._fail(session, slug, "no_session", ctx)
        if not await self._domain_ok(session, provider, email):
            raise await self._fail(session, slug, "domain_not_allowed", ctx)
        taken = (
            await session.execute(
                select(AuthIdentity).where(
                    AuthIdentity.provider_id == provider.id, AuthIdentity.subject == subject
                )
            )
        ).scalar_one_or_none()
        if taken is not None and taken.user_id != uid:
            raise await self._fail(session, slug, "identity_already_linked", ctx)
        if taken is None:
            session.add(
                AuthIdentity(
                    user_id=uid,
                    provider_id=provider.id,
                    subject=subject,
                    email=email,
                    created_at=q.clock(),
                )
            )
        q.audit.write(
            session,
            Events.SSO_LINKED,
            actor=Actor("user", str(uid), user.email, realm_id=realm_of(user)),
            ctx=ctx,
            realm_id=provider.realm_id,
            target_type="user",
            target_id=str(uid),
            details={"provider": slug, "by": "signed_in_link"},
        )
        await session.commit()
        return SsoResult("link", safe_next(saved.get("next")))

    async def _finish_step_up(
        self,
        session: AsyncSession,
        provider: SsoProvider,
        saved: dict[str, Any],
        subject: str,
        claims: dict[str, Any],
        ctx: RequestContext,
    ) -> SsoResult:
        q = self.q
        slug = provider.slug
        identity = (
            await session.execute(
                select(AuthIdentity).where(
                    AuthIdentity.provider_id == provider.id, AuthIdentity.subject == subject
                )
            )
        ).scalar_one_or_none()
        if identity is None or str(identity.user_id) != saved.get("uid"):
            raise await self._fail(session, slug, "step_up_wrong_person", ctx)
        # prompt=login is only proven by auth_time; `iat` says when the token was minted, not
        # when the person typed their password, so a provider that omits it fails closed
        try:
            auth_time = float(claims["auth_time"])
        except (KeyError, TypeError, ValueError):
            raise await self._fail(session, slug, "step_up_not_fresh", ctx) from None
        if q.clock().timestamp() - auth_time > 120:  # they must have just logged in again
            raise await self._fail(session, slug, "step_up_not_fresh", ctx)
        # the session that began the step-up, not whichever of their sessions was seen last
        try:
            began = uuid.UUID(str(saved.get("sid")))
        except ValueError:
            raise await self._fail(session, slug, "no_session", ctx) from None
        auth_session = (
            await session.execute(
                select(AuthSession).where(
                    AuthSession.id == began,
                    AuthSession.user_id == identity.user_id,
                    AuthSession.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if auth_session is None:
            raise await self._fail(session, slug, "no_session", ctx)
        auth_session.step_up_at = q.clock()
        user = await session.get(User, identity.user_id)
        q.audit.write(
            session,
            Events.STEP_UP,
            actor=Actor("user", str(identity.user_id), user.email if user else ""),
            ctx=ctx,
            realm_id=provider.realm_id,
            details={"method": f"sso:{slug}"},
        )
        await session.commit()
        return SsoResult("step_up", safe_next(saved.get("next")))
