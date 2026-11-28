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

import asyncio
import hashlib
import json
import time
import uuid
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx
import jwt
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..batching import release_connection
from ..config import RequestContext
from ..errors import AuthError, Conflict, NotFound
from ..models import (
    INSTANCE_REALM_ID,
    AuthIdentity,
    AuthSession,
    InstanceSetting,
    ProjectMember,
    Realm,
    SsoProvider,
    User,
)
from ..operations.sinks import ensure_public_host, pin_address

if TYPE_CHECKING:
    from ..app import Qauth
from .sso_common import (  # noqa: F401  (the names this module has always offered)
    _SLUG,
    ALLOWED_ALGS,
    BACKCHANNEL_EVENT,
    DISCOVERY_FAILURE_TTL,
    DISCOVERY_TTL,
    JWKS_TTL,
    MAX_IDP_RESPONSE,
    SsoFailed,
    SsoNotInvited,
    _clean_domains,
    _password_key,
    safe_next,
)
from .sso_signin import SigninMixin


class SsoService(SigninMixin):
    def __init__(self, q: Qauth) -> None:
        self.q = q
        # tests replace this to talk to a fake identity provider
        self._default_factory: Callable[[], httpx.AsyncClient] = lambda: httpx.AsyncClient(
            timeout=10.0, follow_redirects=False
        )
        self.client_factory: Callable[[], httpx.AsyncClient] = self._default_factory
        # SRV-366: the per-read timeout restarts on every chunk, so a provider that trickles bytes
        # could hold a request open for ever: the whole exchange gets this many seconds in all
        self.request_deadline = 30.0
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
        return (
            realm_id != INSTANCE_REALM_ID
            and user is not None
            and await self._is_pool_admin(session, user)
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
            raise AuthError(
                "auto_create_needs_domains", status=422
            )  # never "anyone the provider vouches for"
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

    async def _json_request(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        """One request to an identity provider. The body is read in pieces and refused past
        `MAX_IDP_RESPONSE` bytes, so a hostile or broken provider cannot make us hold a huge
        document in memory, and the whole exchange has a total deadline (SRV-366). Raises
        httpx.HTTPError or ValueError on any problem."""
        try:
            return await asyncio.wait_for(
                self._fetch_json(method, url, **kwargs), self.request_deadline
            )
        except TimeoutError:
            raise httpx.ReadTimeout("identity provider took too long") from None

    async def _fetch_json(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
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
            session,
            f"idp-jti:{provider.id.hex}:{hashlib.sha256(str(claims['jti']).encode()).hexdigest()}",
            ttl=3600,
            now=q.clock(),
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
