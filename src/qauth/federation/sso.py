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

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlencode, urlsplit

import httpx
import jwt
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events, realm_of
from ..batching import release_connection
from ..config import RequestContext
from ..errors import AuthError, Conflict, Forbidden, InvalidToken, NotFound
from ..identity.sessions import TokenPair
from ..models import (
    INSTANCE_REALM_ID,
    AuthIdentity,
    AuthSession,
    InstanceSetting,
    Invitation,
    ProjectMember,
    Realm,
    SsoProvider,
    User,
)
from ..operations.sinks import ensure_public_host, pin_address
from ..principal import Principal
from ..tokens import hash_token

if TYPE_CHECKING:
    from ..app import Qauth

ALLOWED_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA")
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
PASSWORD_LOGIN_SETTING = "password_login"
DISCOVERY_TTL, JWKS_TTL = 3600.0, 600.0
DISCOVERY_FAILURE_TTL = 10.0  # SRV-067: a down IdP is not asked again for this long
MAX_IDP_RESPONSE = 256 * 1024  # bytes read from an identity provider before giving up
_SLUG = re.compile(r"[a-z][a-z0-9-]{1,47}")


class SsoFailed(AuthError):
    """Any problem with a single sign-on attempt. The reason is audited, never shown."""

    code = "sso_failed"
    status = 400


class SsoNotInvited(AuthError):
    code = "sso_not_invited"
    status = 403


@dataclass(frozen=True)
class SsoResult:
    kind: str  # "login" | "step_up" | "link"
    redirect_to: str
    tokens: TokenPair | None = None


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def safe_next(value: str | None) -> str:
    """Only a path on this site (no open redirect): starts with one slash, no scheme, no `//`."""
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return "/"
    if urlsplit(value).scheme or urlsplit(value).netloc or "\n" in value or "\r" in value:
        return "/"
    return value[:500]


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else None)


def _password_key(realm_id: uuid.UUID) -> str:
    return (
        PASSWORD_LOGIN_SETTING
        if realm_id == INSTANCE_REALM_ID
        else f"{PASSWORD_LOGIN_SETTING}:{realm_id}"
    )


def _clean_domains(values: list[str]) -> list[str]:
    """`@Acme.com.` and `acme.com` are the same domain; lists are deduplicated and capped."""
    out: list[str] = []
    for value in values:
        d = value.strip().lower().removeprefix("@").rstrip(".")
        if d and len(d) <= 253 and d not in out:
            out.append(d)
    return out


class SsoService:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        # tests replace this to talk to a fake identity provider
        self._default_factory: Callable[[], httpx.AsyncClient] = lambda: httpx.AsyncClient(
            timeout=10.0, follow_redirects=False
        )
        self.client_factory: Callable[[], httpx.AsyncClient] = self._default_factory
        self._discovery: dict[str, tuple[float, dict[str, Any]]] = {}
        self._jwks: dict[str, tuple[float, dict[str, Any]]] = {}
        self._discovery_failed: dict[str, float] = {}  # issuer -> when the last fetch failed

    # ---- password login switch (lockout-safe: `qauth enable-password-login` reverses it) ----

    async def password_login_enabled(
        self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID
    ) -> bool:
        """Whether people of one pool may sign in with a password (on unless an administrator of
        that pool required single sign-on)."""
        row = await session.get(InstanceSetting, _password_key(realm_id))
        return True if row is None else bool(row.value.get("enabled", True))

    async def password_allowed(
        self, session: AsyncSession, realm_id: uuid.UUID, user: User | None
    ) -> bool:
        """May this person use a password now? Yes while the pool allows it. In a pool that
        requires single sign-on, only its administrators may (the break-glass: if the provider
        breaks, someone can still get in and fix it). QAuth's own pool has no such exception: its
        way back is `qauth enable-password-login` on the server."""
        if await self.password_login_enabled(session, realm_id):
            return True
        return realm_id != INSTANCE_REALM_ID and user is not None and await self._is_pool_admin(
            session, user
        )

    async def _is_pool_admin(self, session: AsyncSession, user: User) -> bool:
        flagged = await session.execute(
            select(ProjectMember.user_id)
            .where(ProjectMember.user_id == user.id, ProjectMember.is_admin.is_(True))
            .limit(1)
        )
        return flagged.first() is not None

    async def _lock_pool_login(self, session: AsyncSession, realm_id: uuid.UUID) -> None:
        """SRV-095: serialize the changes that could leave a pool with no way to sign in (turn
        passwords off, disable or delete the last provider). A pool has a row to lock; the instance
        has its password setting row, when it exists."""
        if realm_id == INSTANCE_REALM_ID:
            await session.get(InstanceSetting, _password_key(realm_id), with_for_update=True)
        else:
            await session.execute(select(Realm.id).where(Realm.id == realm_id).with_for_update())

    async def set_password_login(
        self,
        session: AsyncSession,
        enabled: bool,
        *,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        actor_user_id: uuid.UUID | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Turn password sign-in off (SSO only) or back on, for one pool. Off is refused unless a
        provider of that pool is enabled, so an admin cannot lock everyone out by accident. In an
        app's or group's pool the administrator doing it must also have signed in through one of
        its providers, which proves single sign-on works before passwords go."""
        await self._lock_pool_login(session, realm_id)
        if not enabled:
            providers = await self.list_providers(session, realm_id)
            if not any(p.enabled for p in providers):
                raise Conflict("no_sso_provider")
            if realm_id != INSTANCE_REALM_ID or actor_user_id is not None:
                # SRV-069: a person acting through the API proves the provider works for them,
                # for QAuth's own sign-in too; the command line and library calls name nobody
                linked = (
                    await session.execute(
                        select(AuthIdentity.id)
                        .join(SsoProvider, SsoProvider.id == AuthIdentity.provider_id)
                        .where(
                            AuthIdentity.user_id == actor_user_id,
                            SsoProvider.realm_id == realm_id,
                            SsoProvider.enabled.is_(True),
                        )
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if actor_user_id is None or linked is None:
                    raise Conflict("sso_not_verified")
        key = _password_key(realm_id)
        row = await session.get(InstanceSetting, key)
        if row is None:
            session.add(InstanceSetting(key=key, value={"enabled": enabled}))
        else:
            row.value = {"enabled": enabled}
        self.q.audit.write(
            session,
            Events.PASSWORD_LOGIN,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            details={"enabled": enabled},
        )
        await session.commit()

    # ---- providers (admin) ----

    async def list_providers(
        self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID
    ) -> list[SsoProvider]:
        """The providers of one pool of people (QAuth's own by default)."""
        rows = await session.execute(
            select(SsoProvider).where(SsoProvider.realm_id == realm_id).order_by(SsoProvider.slug)
        )
        return list(rows.scalars().all())

    async def public_providers(
        self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID
    ) -> list[dict[str, str]]:
        return [
            {"slug": p.slug, "label": p.label}
            for p in await self.list_providers(session, realm_id)
            if p.enabled
        ]

    async def _check_issuer(self, issuer: str) -> None:
        parts = urlsplit(issuer)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.query:
            raise AuthError("invalid_issuer", status=422)
        await ensure_public_host(parts.hostname, allow_private=self.q.config.allow_private_idp)

    async def create_provider(
        self,
        session: AsyncSession,
        *,
        slug: str,
        label: str,
        issuer: str,
        client_id: str,
        client_secret: str,
        scopes: str = "openid email profile",
        allowed_domains: list[str] | None = None,
        enabled: bool = True,
        auto_create: bool = False,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> SsoProvider:
        if not _SLUG.fullmatch(slug) or not label.strip() or not client_id or not client_secret:
            raise AuthError("invalid_provider", status=422)
        if "openid" not in scopes.split():
            raise AuthError("invalid_provider", status=422)
        await self._check_issuer(issuer)
        domains = _clean_domains(allowed_domains or [])
        if auto_create and not domains:
            raise AuthError("auto_create_needs_domains", status=422)  # never "anyone the provider vouches for"
        provider = SsoProvider(
            realm_id=realm_id,
            slug=slug,
            label=label.strip()[:100],
            issuer=issuer.rstrip("/"),
            client_id=client_id,
            client_secret_enc=self.q.box.encrypt(client_secret),
            scopes=scopes[:300],
            allowed_domains=domains,
            enabled=enabled,
            auto_create=auto_create,
            created_at=self.q.clock(),
        )
        session.add(provider)
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()
            raise Conflict("provider_exists") from None
        await self.q.domains.track(session, realm_id, provider.allowed_domains)
        self.q.audit.write(
            session,
            Events.SSO_PROVIDER,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            target_type="sso_provider",
            target_id=slug,
            details={
                "issuer": provider.issuer,
                "enabled": enabled,
                "auto_create": auto_create,
                "action": "created",
            },
        )
        await session.commit()
        return provider

    async def update_provider(
        self,
        session: AsyncSession,
        slug: str,
        *,
        label: str | None = None,
        client_secret: str | None = None,
        scopes: str | None = None,
        allowed_domains: list[str] | None = None,
        enabled: bool | None = None,
        auto_create: bool | None = None,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> SsoProvider:
        provider = await self._provider(
            session, slug, require_enabled=False, lock=True, realm_id=realm_id
        )
        if label is not None:
            provider.label = label.strip()[:100]
        if client_secret:
            provider.client_secret_enc = self.q.box.encrypt(client_secret)
        if scopes is not None:
            if "openid" not in scopes.split():
                raise AuthError("invalid_provider", status=422)
            provider.scopes = scopes[:300]
        if allowed_domains is not None:
            provider.allowed_domains = _clean_domains(allowed_domains)
            await self.q.domains.track(session, realm_id, provider.allowed_domains)
        if auto_create is not None:
            provider.auto_create = auto_create
        if provider.auto_create and not provider.allowed_domains:
            raise AuthError("auto_create_needs_domains", status=422)
        if enabled is not None:
            if not enabled:
                await self._lock_pool_login(session, realm_id)
            if not enabled and not await self.password_login_enabled(session, realm_id):
                others = [
                    p
                    for p in await self.list_providers(session, realm_id)
                    if p.enabled and p.slug != slug
                ]
                if not others:
                    raise Conflict("last_sign_in_method")  # nobody could sign in
            provider.enabled = enabled
        self.q.audit.write(
            session,
            Events.SSO_PROVIDER,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            target_type="sso_provider",
            target_id=slug,
            details={
                "action": "updated",
                "enabled": provider.enabled,
                "auto_create": provider.auto_create,
            },
        )
        await session.commit()
        return provider

    async def delete_provider(
        self,
        session: AsyncSession,
        slug: str,
        *,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        provider = await self._provider(
            session, slug, require_enabled=False, lock=True, realm_id=realm_id
        )
        await self._lock_pool_login(session, realm_id)
        if not await self.password_login_enabled(session, realm_id):
            others = [
                p
                for p in await self.list_providers(session, realm_id)
                if p.enabled and p.slug != slug
            ]
            if not others:
                raise Conflict("last_sign_in_method")
        await session.execute(delete(AuthIdentity).where(AuthIdentity.provider_id == provider.id))
        await session.delete(provider)
        self.q.audit.write(
            session,
            Events.SSO_PROVIDER,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            target_type="sso_provider",
            target_id=slug,
            details={"action": "deleted"},
        )
        await session.commit()
        self._discovery.pop(provider.issuer, None)
        self._discovery_failed.pop(provider.issuer, None)
        self._jwks.pop(provider.issuer, None)

    async def _provider(
        self,
        session: AsyncSession,
        slug: str,
        *,
        require_enabled: bool = True,
        lock: bool = False,
        realm_id: uuid.UUID | None = None,
    ) -> SsoProvider:
        """`realm_id` (an administrator's own pool) makes another pool's provider not exist."""
        stmt = select(SsoProvider).where(SsoProvider.slug == slug)
        if lock:
            stmt = stmt.with_for_update()
        provider = (await session.execute(stmt)).scalar_one_or_none()
        if (
            provider is None
            or (require_enabled and not provider.enabled)
            or (realm_id is not None and provider.realm_id != realm_id)
        ):
            raise NotFound("provider_not_found")
        return provider

    # ---- talking to the identity provider ----

    async def _json_request(
        self, method: str, url: str, **kwargs: Any
    ) -> dict[str, Any]:
        """One request to an identity provider. The body is read in pieces and refused past
        `MAX_IDP_RESPONSE` bytes, so a hostile or broken provider cannot make us hold a huge
        document in memory. Raises httpx.HTTPError or ValueError on any problem."""
        headers = {"Accept": "application/json"}
        extensions: dict[str, Any] = {}
        if self.client_factory is self._default_factory:
            # connect to the address that was just checked, so a second DNS answer cannot point
            # somewhere else (a replaced client factory is the caller's own transport)
            host = urlsplit(url).hostname or ""
            try:
                addresses = await ensure_public_host(
                    host, allow_private=self.q.config.allow_private_idp
                )
            except AuthError as exc:  # discovery-derived URLs (token, keys) land here too
                raise ValueError("identity provider host is not a public address") from exc
            url, extra, extensions = pin_address(url, addresses)
            headers.update(extra)
        client = self.client_factory()
        try:
            async with client.stream(
                method, url, headers=headers, extensions=extensions, **kwargs
            ) as response:
                response.raise_for_status()
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_IDP_RESPONSE:
                        raise ValueError("identity provider response too large")
        finally:
            await client.aclose()
        data = json.loads(bytes(body))
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")  # noqa: TRY004  (callers catch ValueError)
        return data

    async def _get_json(self, url: str) -> dict[str, Any]:
        return await self._json_request("GET", url)

    async def discovery(self, provider: SsoProvider, *, fresh: bool = False) -> dict[str, Any]:
        """The provider's discovery document. A failure is remembered for a few seconds, so
        anonymous sign-in attempts do not each wait on a provider that is down; `fresh` (the
        admin's test button) ignores that memory."""
        cached = self._discovery.get(provider.issuer)
        if cached and time.monotonic() - cached[0] < DISCOVERY_TTL:
            return cached[1]
        failed = self._discovery_failed.get(provider.issuer)
        if not fresh and failed is not None and time.monotonic() - failed < DISCOVERY_FAILURE_TTL:
            raise ValueError("identity provider unavailable")
        try:
            doc = await self._get_json(provider.issuer + "/.well-known/openid-configuration")
        except Exception:
            if len(self._discovery_failed) < 1000:
                self._discovery_failed[provider.issuer] = time.monotonic()
            raise
        self._discovery_failed.pop(provider.issuer, None)
        if str(doc.get("issuer", "")).rstrip("/") != provider.issuer:
            raise ValueError("issuer mismatch in discovery document")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not str(doc.get(key, "")).startswith("https://"):
                raise ValueError(f"discovery document has no https {key}")
        self._discovery[provider.issuer] = (time.monotonic(), doc)
        return doc

    async def _signing_key(self, provider: SsoProvider, kid: str | None, alg: str) -> Any:
        doc = await self.discovery(provider)
        for attempt in (0, 1):
            cached = self._jwks.get(provider.issuer)
            fresh = cached is not None and time.monotonic() - cached[0] <= JWKS_TTL
            # an unknown key id may force a re-read, but not more than once per 5 seconds
            refetch = attempt == 1 and (cached is None or time.monotonic() - cached[0] > 5)
            if refetch or not fresh:
                jwks = await self._get_json(doc["jwks_uri"])
                self._jwks[provider.issuer] = (time.monotonic(), jwks)
            keys = self._jwks[provider.issuer][1].get("keys", [])
            usable = [
                k
                for k in keys
                if k.get("use", "sig") == "sig" and (kid is None or k.get("kid") == kid)
            ]
            if kid is None and len(usable) != 1:
                usable = []
            if usable:
                return jwt.PyJWK.from_dict(usable[0], algorithm=alg).key
        raise SsoFailed()  # unknown key even after re-reading the key set

    async def _verify_jwt(
        self, provider: SsoProvider, token: str, *, require: list[str]
    ) -> dict[str, Any]:
        """Check an ID token or logout token from this provider."""
        header = jwt.get_unverified_header(token)
        alg = header.get("alg", "")
        if alg not in ALLOWED_ALGS:  # never `none`, never HMAC with a public key
            raise jwt.InvalidAlgorithmError("algorithm not allowed")
        key = await self._signing_key(provider, header.get("kid"), alg)
        claims: dict[str, Any] = jwt.decode(
            token,
            key,
            algorithms=[alg],
            audience=provider.client_id,
            issuer=[provider.issuer, provider.issuer + "/"],  # IdPs differ on a trailing slash
            options={
                "require": require,
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )
        now, leeway = self.q.clock().timestamp(), self.q.config.sso_clock_leeway
        if "exp" in claims and float(claims["exp"]) < now - leeway:
            raise jwt.ExpiredSignatureError("token expired")
        if "iat" in claims and float(claims["iat"]) > now + leeway:
            raise jwt.ImmatureSignatureError("token issued in the future")
        if "nbf" in claims and float(claims["nbf"]) > now + leeway:
            raise jwt.ImmatureSignatureError("token not valid yet")
        aud = claims.get("aud")
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != provider.client_id:
            raise jwt.InvalidAudienceError("azp does not match")
        return claims

    def _redirect_uri(self, slug: str) -> str:
        base = self.q.config.public_url
        if not base:
            raise AuthError("public_url_required", status=500)
        return f"{base.rstrip('/')}{self.q.auth_prefix}/sso/{slug}/callback"

    async def test_provider(
        self,
        session: AsyncSession,
        slug: str,
        *,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        """Fetch the discovery document and key set, to show an admin that the setup is right."""
        provider = await self._provider(session, slug, require_enabled=False, realm_id=realm_id)
        await release_connection(session)
        try:
            doc = await self.discovery(provider, fresh=True)
            jwks = await self._get_json(doc["jwks_uri"])
        except Exception as exc:
            self.q.audit.write(
                session,
                Events.SSO_TESTED,
                outcome="failure",
                actor=actor,
                ctx=ctx,
                realm_id=realm_id,
                target_type="sso_provider",
                target_id=slug,
            )
            await session.commit()
            raise AuthError("sso_test_failed", status=502, reason=str(exc)[:200]) from exc
        self.q.audit.write(
            session,
            Events.SSO_TESTED,
            actor=actor,
            ctx=ctx,
            realm_id=realm_id,
            target_type="sso_provider",
            target_id=slug,
        )
        await session.commit()
        return {
            "issuer": doc["issuer"],
            "keys": len(jwks.get("keys", [])),
            "redirect_uri": self._redirect_uri(slug) if self.q.config.public_url else None,
        }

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
            if isinstance(methods, list) and "client_secret_basic" in methods and (
                "client_secret_post" not in methods
            ):  # the provider only takes the secret in an Authorization header
                extra["auth"] = httpx.BasicAuth(
                    quote(provider.client_id, safe=""), quote(secret, safe="")
                )
            else:
                form["client_secret"] = secret
            token_doc = await self._json_request(
                "POST", doc["token_endpoint"], data=form, **extra
            )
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
                if existing.is_admin or await self._is_pool_admin(session, existing):  # app admins too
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
            pool = (await q.realms.of_client(session, project) if project else None) or INSTANCE_REALM_ID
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
            raise await self._fail(session, slug, "auto_create_domain_not_allowed", ctx, SsoNotInvited())
        if not verified:
            raise await self._fail(session, slug, "auto_create_email_unverified", ctx, SsoNotInvited())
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
            raise await self._fail(session, slug, "auto_create_address_taken", ctx, SsoNotInvited()) from None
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
            session, user, "user.created", email=user.email, **({"name": user.display_name} if user.display_name else {})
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

    # ---- back-channel logout (the IdP tells us someone signed out there) ----

    async def backchannel_logout(
        self,
        session: AsyncSession,
        slug: str,
        logout_token: str,
        *,
        ctx: RequestContext = NO_CONTEXT,
    ) -> int:
        """OIDC Back-Channel Logout 1.0. Returns how many sessions were ended."""
        q = self.q
        try:
            provider = await self._provider(session, slug)
            claims = await self._verify_jwt(
                provider, logout_token, require=["iss", "aud", "iat", "jti", "events"]
            )
            age = q.clock().timestamp() - float(claims["iat"])
            if age > 300 + q.config.sso_clock_leeway:  # no exp claim, so bound how old it may be
                raise ValueError("logout token too old")
        except (NotFound, jwt.PyJWTError, ValueError, httpx.HTTPError, SsoFailed):
            raise await self._fail(session, slug, "invalid_logout_token", ctx) from None
        events = claims.get("events")
        if not isinstance(events, dict) or BACKCHANNEL_EVENT not in events or "nonce" in claims:
            raise await self._fail(session, slug, "not_a_logout_token", ctx)
        sub, sid = claims.get("sub"), claims.get("sid")
        if not sub and not sid:
            raise await self._fail(session, slug, "no_subject", ctx)
        if not await q.stores.ephemeral.claim(
            session, f"idp-jti:{provider.id.hex}:{hashlib.sha256(str(claims['jti']).encode()).hexdigest()}", ttl=3600, now=q.clock()
        ):
            raise await self._fail(session, slug, "replayed", ctx)
        user_id: uuid.UUID | None = None
        if sub:
            identity = (
                await session.execute(
                    select(AuthIdentity).where(
                        AuthIdentity.provider_id == provider.id, AuthIdentity.subject == str(sub)
                    )
                )
            ).scalar_one_or_none()
            user_id = identity.user_id if identity else None
        # only sessions this provider started: another provider could send a colliding sid
        stmt = select(AuthSession.id, AuthSession.user_id).where(
            AuthSession.revoked_at.is_(None), AuthSession.auth_method == f"sso:{provider.slug}"
        )
        if sid:
            stmt = stmt.where(AuthSession.idp_sid == str(sid))
            if user_id is not None:
                stmt = stmt.where(AuthSession.user_id == user_id)
        elif user_id is not None:
            # SRV-081: a logout for a person ends all their sessions from this provider, with or
            # without a provider session id (the provider need not send one at sign-in)
            stmt = stmt.where(AuthSession.user_id == user_id)
        else:
            await session.commit()
            return 0
        rows = (await session.execute(stmt)).all()
        ended = 0
        for owner in {r[1] for r in rows}:
            ended += len(
                await q.sessions._revoke(
                    session, [r[0] for r in rows if r[1] == owner], owner, "idp_logout", ctx
                )
            )
        return ended
