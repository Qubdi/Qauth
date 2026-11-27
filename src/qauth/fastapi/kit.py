# SPDX-License-Identifier: Apache-2.0
"""FastAPI integration: the auth router and the dependencies a product uses.

Note: no `from __future__ import annotations` here. FastAPI reads dependency annotations when the
function is defined, and these functions are built inside a class from per-instance objects.
"""

import base64
import dataclasses
import hmac
import logging
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from typing import Annotated, Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException

from fastapi import APIRouter, BackgroundTasks, Depends, FastAPI, Query, Request, Response

from ..app import Qauth
from ..audit import Actor, Events
from ..authz import INSTANCE, Scope
from ..config import RequestContext
from ..errors import AuthError, Forbidden, InvalidToken
from ..federation.oidc_provider import OidcError
from ..federation.sso import SsoFailed
from ..identity.impersonation import forbid_impersonated
from ..identity.sessions import LoginResult
from ..models import INSTANCE_REALM_ID, Invitation
from ..principal import Principal
from ..tenancy.rbac import matches
from ..tokens import hash_token
from . import schemas as sc
from .net import BodyLimit, NoStore, device_of, parse_networks, read_capped, request_context

log = logging.getLogger(__name__)

CSRF_HEADER = "x-csrf-token"
# retry_after is deliberately not here: a locked account must look like a wrong password in the
# body, and differ only by the Retry-After header.
_SAFE_EXTRAS = {"rules", "scope", "holders", "reason"}


def session_dependency(engine: AsyncEngine) -> Callable[[], AsyncIterator[AsyncSession]]:
    """A `get_session` dependency with the settings qauth needs (`expire_on_commit=False`)."""
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def get_session() -> AsyncIterator[AsyncSession]:
        async with maker() as session:
            yield session

    return get_session


def add_error_handlers(app: FastAPI, prefix: str = "") -> None:
    """Turn qauth errors into `{"error": {"code": ...}}` responses with the right status. With a
    `prefix`, unknown routes (404), wrong methods (405) and unexpected failures (500) under it
    answer in the same shape too; the rest of the product's app keeps its own answers (API-004)."""

    def ours(request: Request) -> bool:
        return bool(prefix) and (request.url.path + "/").startswith(prefix.rstrip("/") + "/") and (
            "/scim/v2" not in request.url.path  # the directory protocol has its own error schema
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if not ours(request):
            return await http_exception_handler(request, exc)
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        headers = dict(exc.headers or {})
        headers["Cache-Control"] = "no-store"
        return JSONResponse(
            {"error": {"code": code}}, status_code=exc.status_code, headers=headers
        )

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> Response:
        if not ours(request):
            return PlainTextResponse("Internal Server Error", status_code=500)
        return JSONResponse(
            {"error": {"code": "internal_error"}},
            status_code=500,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(AuthError)
    async def handle_auth_error(request: Request, exc: AuthError) -> JSONResponse:
        headers: dict[str, str] = {}
        if exc.status == 401:
            headers["WWW-Authenticate"] = "Bearer"
        retry = exc.extra.get("retry_after")
        if retry:
            headers["Retry-After"] = str(int(retry))
        error: dict[str, Any] = {"code": exc.code}
        error.update({k: v for k, v in exc.extra.items() if k in _SAFE_EXTRAS and v is not None})
        headers["Cache-Control"] = "no-store"
        return JSONResponse({"error": error}, status_code=exc.status, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        # the default answer echoes the submitted input, which can be a password
        fields = [".".join(str(p) for p in e["loc"] if p != "body") for e in exc.errors()]
        return JSONResponse(
            {"error": {"code": "invalid_request", "fields": fields}},
            status_code=422,
            headers={"Cache-Control": "no-store"},
        )


def _user_out(user: Any) -> sc.UserOut:
    return sc.UserOut(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        is_admin=user.is_admin,
        mfa_enabled=user.mfa_enabled,
        must_change_password=user.must_change_password,
        email_verified=user.email_verified,
    )


class AuthKit:
    """Build one per product: `kit = AuthKit(qauth, get_session)`, then `kit.install(app)`.

    Use `kit.Principal` (any signed-in caller) and `kit.require("perm", scope)` as dependencies.
    """

    def __init__(
        self,
        q: Qauth,
        get_session: Callable[..., Any],
        *,
        prefix: str = "/auth",
        cookie_secure: bool = True,
        refresh_in_body: bool = False,
        get_read_session: Callable[..., Any] | None = None,
    ) -> None:
        self.q = q
        self.prefix = prefix
        self._secure = cookie_secure
        self._body = refresh_in_body
        self._config_cache: dict[str, tuple[float, sc.ConfigOut]] = {}
        self._trusted = parse_networks(q.config.trusted_proxies)

        self.get_session = get_session

        @asynccontextmanager
        async def open_session() -> AsyncIterator[AsyncSession]:
            """A session outside a request (used to notify products of a logout)."""
            generator = get_session()
            opened = await generator.__anext__()
            try:
                yield opened
            finally:
                await generator.aclose()

        q.session_factory = open_session
        q.auth_prefix = prefix
        if q.config.public_url:
            q.oidc_issuer = f"{q.config.public_url.rstrip('/')}{prefix}/oidc"
        self.SessionDep = Annotated[AsyncSession, Depends(get_session)]
        # for routes that only read and can wait a few seconds for the newest rows (reports, the activity log):
        # a read replica when the product has one, else the same session as everything else
        self.ReadSessionDep = Annotated[AsyncSession, Depends(get_read_session or get_session)]

        def get_ctx(request: Request) -> RequestContext:
            return request_context(
                request,
                self._trusted,
                allow_unknown=q.config.allow_unknown_client_address,
                country_header=q.config.country_header,
            )

        self.CtxDep = Annotated[RequestContext, Depends(get_ctx)]
        bearer = HTTPBearer(auto_error=False)
        SessionDep, CtxDep = self.SessionDep, self.CtxDep

        async def authenticated(
            credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
            session: SessionDep,
            ctx: CtxDep,
        ) -> Principal:
            """Any valid bearer (session or API token), even one that is restricted."""
            if credentials is None:
                raise InvalidToken()
            return await q.authenticate(session, credentials.credentials, ctx=ctx)

        async def user_session(
            principal: Annotated[Principal, Depends(authenticated)],
        ) -> Principal:
            """A signed-in person (not an API token). For account-management endpoints, which
            stay available while MFA enrollment or a password change is still owed."""
            if principal.kind != "user":
                raise Forbidden("session_required")
            return principal

        async def current_principal(
            principal: Annotated[Principal, Depends(authenticated)],
        ) -> Principal:
            """The default for product endpoints: blocks callers who still owe MFA enrollment
            or a new password."""
            if principal.restricted:
                raise Forbidden("mfa_enrollment_required")
            if principal.must_change_password:
                raise Forbidden("must_change_password")
            return principal

        self.Authenticated = Annotated[Principal, Depends(authenticated)]
        self.UserSession = Annotated[Principal, Depends(user_session)]
        self.Principal = Annotated[Principal, Depends(current_principal)]
        self._current = current_principal
        self.router = self._build_router()

    # ---- helpers for products ----

    def require(
        self,
        permission: str,
        scope: Scope | Callable[[Request], Scope] = INSTANCE,
        parents: Sequence[Scope] | Callable[[Request], Sequence[Scope]] = (),
    ) -> Callable[..., Any]:
        """A dependency that returns the caller if they hold `permission` at `scope`, else 403.
        `scope` and `parents` may be functions of the request (to read a workspace id from the
        path, for example)."""
        q, SessionDep = self.q, self.SessionDep
        current = self._current

        async def dependency(
            request: Request,
            principal: Annotated[Principal, Depends(current)],
            session: SessionDep,
        ) -> Principal:
            where = scope(request) if callable(scope) else scope
            above = parents(request) if callable(parents) else parents
            await q.rbac.require(session, principal, permission, where, above)
            return principal

        return dependency

    def require_aal(self, level: int = 2) -> Callable[..., Any]:
        """A dependency demanding a session that proved `level` factors (2: password and a code
        or key). A person without two-step verification set up is told to enroll; one who has it
        but signed in with one factor (single sign-on) is told to step up."""
        current = self._current

        async def dependency(principal: Annotated[Principal, Depends(current)]) -> Principal:
            if principal.kind != "user":
                raise Forbidden("session_required")
            if principal.aal < level:
                raise AuthError(
                    "aal2_required" if principal.mfa_enabled else "mfa_enrollment_required",
                    status=403,
                )
            return principal

        return dependency

    def require_step_up(self, max_age: int | None = None) -> Callable[..., Any]:
        """A dependency demanding a recent step-up (password and MFA re-entered)."""
        q = self.q
        current = self._current

        async def dependency(principal: Annotated[Principal, Depends(current)]) -> Principal:
            q.stepup.require(principal, max_age)
            return principal

        return dependency

    def install(self, app: FastAPI) -> None:
        add_error_handlers(app, self.prefix)
        app.add_middleware(BodyLimit, limit=self.q.config.max_body_bytes, prefix=self.prefix)
        app.add_middleware(NoStore, prefix=self.prefix)
        app.include_router(self.router)

    # ---- cookies ----

    def _is_secure(self) -> bool:
        # Explicit on purpose: behind a TLS-terminating proxy the app sees "http", so guessing
        # from the request scheme would silently drop the Secure flag in production.
        return self._secure

    def _names(self, request: Request) -> tuple[str, str]:
        if self._is_secure():  # __Host- pins the cookie to this host, over https, at "/"
            return "__Host-qauth_refresh", "__Host-qauth_csrf"
        return "qauth_refresh", "qauth_csrf"

    def _set_cookies(self, request: Request, response: Response, refresh_token: str) -> None:
        refresh_name, csrf_name = self._names(request)
        secure = self._is_secure()
        response.set_cookie(
            refresh_name,
            refresh_token,
            max_age=self.q.config.refresh_ttl,
            httponly=True,
            secure=secure,
            samesite="lax",
            path="/",
        )
        response.set_cookie(
            csrf_name,
            secrets.token_urlsafe(24),
            max_age=self.q.config.refresh_ttl,
            httponly=False,
            secure=secure,
            samesite="lax",
            path="/",
        )

    def _sso_cookie_name(self, request: Request) -> str:
        return "__Host-qauth_sso" if self._is_secure() else "qauth_sso"

    def _set_sso_cookie(self, request: Request, response: Response, value: str) -> None:
        response.set_cookie(
            self._sso_cookie_name(request),
            value,
            max_age=600,
            httponly=True,
            secure=self._is_secure(),
            samesite="lax",
            path="/",
        )

    def _clear_sso_cookie(self, request: Request, response: Response) -> None:
        response.delete_cookie(
            self._sso_cookie_name(request),
            path="/",
            secure=self._is_secure(),
            samesite="lax",
        )

    def _clear_cookies(self, request: Request, response: Response) -> None:
        """Sign-out: the refresh and CSRF cookies, and any half-finished SSO attempt."""
        self._clear_sso_cookie(request, response)
        for name in self._names(request):
            response.delete_cookie(name, path="/", secure=self._is_secure(), samesite="lax")

    def _csrf_ok(self, request: Request) -> bool:
        # SEC-254: a browser says where a request comes from (Sec-Fetch-Site). A cookie request
        # that a browser marks cross-site or same-site (another subdomain) is refused whatever its
        # header says; no header (an older browser, a script) leaves the double-submit check alone.
        site = request.headers.get("sec-fetch-site")
        if site is not None and site.strip().lower() not in ("same-origin", "none"):
            return False
        _, csrf_name = self._names(request)
        cookie, header = request.cookies.get(csrf_name, ""), request.headers.get(CSRF_HEADER, "")
        return bool(cookie) and hmac.compare_digest(cookie.encode(), header.encode())

    async def _origin_ok(self, request: Request, session: AsyncSession, client_id: str | None) -> None:
        """SEC-155: a browser page on another origin that signs in for an app must be on that app's
        own list, not just on some other app's."""
        if not client_id:
            return
        from .cors import request_origin

        public = self.q.config.public_url
        own = None
        if public:
            parts = urlsplit(public)
            own = f"{parts.scheme}://{parts.netloc}".lower()
        origin = request_origin(request.headers, request.headers.get("host", ""), own)
        if origin is not None and origin not in await self.q.projects.origins_of(session, client_id):
            raise Forbidden("origin_not_allowed")

    async def _body_token_allowed(self, session: AsyncSession, client_id: str | None) -> bool:
        """SEC-430: with `refresh_in_body` the refresh token goes in the JSON only to a request that
        names a registered app; the first-party pages (no `client_id`) get the cookie alone, so a
        script on them cannot read it."""
        if not self._body or not client_id:
            return False
        return await self.q.oidc._client(session, client_id) is not None

    def _login_out(
        self,
        result: LoginResult,
        request: Request,
        response: Response,
        in_body: bool = False,
    ) -> sc.LoginOut | sc.MfaRequiredOut:
        if result.status == "mfa_required":
            assert result.mfa_ticket is not None
            return sc.MfaRequiredOut(
                mfa_ticket=result.mfa_ticket,
                methods=list(result.mfa_methods),
                webauthn_options=result.webauthn_options,
            )
        assert result.tokens is not None
        self._set_cookies(request, response, result.tokens.refresh_token)
        if result.device_id:
            self._set_device_cookie(request, response, result.device_id)
        return sc.LoginOut(
            access_token=result.tokens.access_token,
            expires_in=result.tokens.expires_in,
            must_change_password=result.must_change_password,
            mfa_enrollment_required=result.mfa_enrollment_required,
            refresh_token=result.tokens.refresh_token if in_body else None,
            device_id=result.device_id,
        )

    def _set_device_cookie(self, request: Request, response: Response, device: str) -> None:
        """The browser's device id: long-lived, so a person's own browser is recognised for months."""
        response.set_cookie(
            "__Host-qauth_device" if self._is_secure() else "qauth_device",
            device,
            max_age=self.q.config.known_address_days * 86400,
            httponly=True,
            secure=self._is_secure(),
            samesite="lax",
            path="/",
        )

    # ---- the router ----

    def _build_router(self) -> APIRouter:
        q, kit = self.q, self
        SessionDep, CtxDep = self.SessionDep, self.CtxDep
        UserSession, Authenticated = self.UserSession, self.Authenticated

        async def no_store(response: Response) -> None:
            response.headers["Cache-Control"] = "no-store"

        router = APIRouter(prefix=self.prefix, tags=["auth"], dependencies=[Depends(no_store)])
        can_invite = self.require("qauth.invitation.manage")
        Inviter = Annotated[Principal, Depends(can_invite)]

        # --- public ---

        async def build_config(session: AsyncSession, client_id: str | None) -> sc.ConfigOut:
            cfg = q.config
            providers = await q.sso.public_providers(session)
            project_name = None
            project = await q.oidc._client(session, client_id) if client_id else None
            if project is not None and project.enabled:
                project_name = project.name
                # a provider belongs to one pool: an app offers its own pool's providers (those
                # its settings allow), never QAuth's own
                allowed = await q.projects.allowed_providers(session, project)
                providers = [
                    p
                    for p in await q.sso.public_providers(session, project.realm_id)
                    if allowed is None or p["slug"] in allowed
                ]
            pw_on = await q.sso.password_login_enabled(
                session, project.realm_id if project else INSTANCE_REALM_ID
            )
            email = await q.email.enabled(session, project=project.client_id if project else None)
            signup = (
                (await q.signup.pool_settings(session, project.realm_id))["mode"]
                if project is not None and project.realm_id != INSTANCE_REALM_ID
                else (await q.signup.settings(session))["mode"]
            )
            rules = await q.realms.password_rules_of_client(
                session, project.client_id if project else None
            )
            return sc.ConfigOut(
                signup_mode=signup,
                password_login=pw_on,
                passkeys=q.passkeys.available(),
                password_break_glass=not pw_on and project is not None,
                mfa_required_for_admins=cfg.mfa_admins_required,
                email=email,
                password_reset=email,
                password_min_length=rules.policy.min_length,
                impersonation=cfg.impersonation_enabled,
                oidc_provider=cfg.oidc_provider_enabled,
                password_rules=sc.PasswordRulesOut(**rules.as_dict()),
                setup=project is None and await q.accounts.bootstrap_open(session),
                setup_token_required=cfg.setup_token is not None,
                project=project_name,
                sso=[p["slug"] for p in providers],
                sso_providers=providers,
            )

        @router.get("/config")
        async def get_config(
            session: SessionDep, client_id: Annotated[str | None, Query(max_length=64)] = None
        ) -> sc.ConfigOut:
            """Public settings for the sign-in page. With `client_id` (an app that sent the person
            here) the single sign-on buttons and email are the ones that app has chosen. Kept for
            `public_config_cache_seconds` per app (SRV-072)."""
            ttl = q.config.public_config_cache_seconds
            key = client_id or ""
            now = time.monotonic()
            hit = kit._config_cache.get(key)
            if ttl > 0 and hit is not None and now - hit[0] < ttl:
                return hit[1]
            out = await build_config(session, client_id)
            if ttl > 0:
                if len(kit._config_cache) >= 256:  # client_id comes from anonymous callers
                    kit._config_cache.clear()
                kit._config_cache[key] = (now, out)
            return out

        @router.get("/health")
        async def health(session: SessionDep, response: Response) -> sc.StatusOut:
            """For load balancers: ok or down (503); Redis trouble is shown to admins only."""
            if await q.ops.status(session) == "down":
                response.status_code = 503
                return sc.StatusOut(status="down")
            return sc.StatusOut()  # degraded detail is for admins (/admin/health)

        @router.post(
            "/introspect", response_model=sc.IntrospectOut, response_model_exclude_unset=True
        )
        async def introspect(
            body: sc.IntrospectIn, request: Request, session: SessionDep, ctx: CtxDep
        ) -> dict[str, Any]:
            """For other products: is this token valid right now, and whose is it? The caller
            sends the shared introspection secret as a bearer token."""
            header = request.headers.get("authorization", "")
            presented, client_id = "", None
            if header.lower().startswith("bearer "):
                presented = header[7:]
            elif header.lower().startswith("basic "):
                # a project's own credentials (its client id and secret): sees that project only
                try:
                    user, _, secret = base64.b64decode(header[6:]).decode().partition(":")
                    client_id, presented = unquote(user), unquote(secret)
                except ValueError:
                    client_id = ""
            project = await q.introspection.check_caller(
                session, presented, ctx, client_id=client_id
            )
            return await q.introspection.introspect(session, body.token, ctx, project=project)

        def public_cache(response: Response) -> None:
            """The public documents (key sets, discovery) may be cached for a minute: a copy
            re-reads its key table every minute anyway, and a verifier that meets an unknown `kid`
            fetches the set again (API-300)."""
            response.headers["Cache-Control"] = "public, max-age=60"

        @router.get("/jwks", response_model=sc.JwksOut)
        async def get_jwks(session: SessionDep, response: Response) -> dict[str, Any]:
            public_cache(response)
            return await q.keys.jwks(session)

        @router.get("/jwks/{realm_id}", response_model=sc.JwksOut)
        async def get_realm_jwks(
            realm_id: uuid.UUID, session: SessionDep, response: Response
        ) -> dict[str, Any]:
            """The public keys of one pool of people (an app's own, or a group's): the keys that
            sign the tokens of the people in it, and no others."""
            if realm_id != INSTANCE_REALM_ID:
                await q.realms.get(session, realm_id)  # 404 for a pool that does not exist
            public_cache(response)
            return await q.keys.jwks(session, realm_id)

        @router.post("/bootstrap", status_code=201)
        async def bootstrap(body: sc.BootstrapIn, session: SessionDep, ctx: CtxDep) -> sc.UserOut:
            user = await q.accounts.bootstrap(
                session,
                email=body.email,
                password=body.password,
                display_name=body.display_name,
                setup_token=body.setup_token,
                ctx=ctx,
            )
            kit._config_cache.clear()  # the sign-in page must stop offering "Set up" at once
            return _user_out(user)

        async def register_open(
            body: sc.RegisterIn, session: AsyncSession, ctx: RequestContext
        ) -> sc.UserOut:
            """Sign-up without an invitation: only when an administrator opened it. With a
            `client_id` it is that app's pool that was opened (its own people, or its group)."""
            if body.client_id is not None:
                user = await q.signup.register_pool(
                    session,
                    client_id=body.client_id,
                    email=body.email,
                    password=body.password,
                    display_name=body.display_name,
                    ctx=ctx,
                )
                out = _user_out(user)
                out.client_id = body.client_id
                return out
            user = await q.signup.register(
                session,
                email=body.email,
                password=body.password,
                display_name=body.display_name,
                ctx=ctx,
            )
            return _user_out(user)

        async def register_invited(
            body: sc.RegisterIn, token: str, session: AsyncSession, ctx: RequestContext
        ) -> sc.UserOut:
            user = await q.accounts.register(
                session,
                token=token,
                email=body.email,
                password=body.password,
                display_name=body.display_name,
                ctx=ctx,
            )
            out = _user_out(user)
            # an invitation to an app puts the person in that app's pool: tell the page which app
            # to sign them in to (the sign-in page needs it to look in the right pool)
            out.client_id = (
                await session.execute(
                    select(Invitation.project).where(Invitation.token_hash == hash_token(token))
                )
            ).scalar_one_or_none()
            return out

        @router.post("/register", status_code=201)
        async def register(body: sc.RegisterIn, session: SessionDep, ctx: CtxDep) -> sc.UserOut:
            if body.token is None:
                return await register_open(body, session, ctx)
            return await register_invited(body, body.token, session, ctx)

        @router.post("/login")
        async def login(
            body: sc.LoginIn, request: Request, response: Response, session: SessionDep, ctx: CtxDep
        ) -> sc.LoginOut | sc.MfaRequiredOut:
            await kit._origin_ok(request, session, body.client_id)
            result = await q.sessions.login(
                session,
                email=body.email,
                password=body.password,
                ctx=dataclasses.replace(ctx, device=device_of(request, body.device_id) or ctx.device),
                realm_id=await q.realms.for_sign_in(session, body.client_id),
            )
            return kit._login_out(
                result, request, response, await kit._body_token_allowed(session, body.client_id)
            )

        @router.post("/passkey/options")
        async def passkey_options(body: sc.PasskeyOptionsIn, session: SessionDep) -> sc.WebAuthnStateOut:
            """Public. Options for `navigator.credentials.get()` that name nobody: the browser
            shows the passkeys it holds for this site."""
            options, state = await q.passkeys.login_options(
                session, await q.realms.for_sign_in(session, body.client_id)
            )
            return sc.WebAuthnStateOut(options=options, state=state)

        @router.post("/passkey/login")
        async def passkey_login(
            body: sc.PasskeyLoginIn,
            request: Request,
            response: Response,
            session: SessionDep,
            ctx: CtxDep,
        ) -> sc.LoginOut | sc.MfaRequiredOut:
            """Public. Sign in with a passkey: no password and no second step."""
            await kit._origin_ok(request, session, body.client_id)
            result = await q.sessions.passkey_login(
                session,
                state=body.state,
                credential=body.credential,
                ctx=ctx,
                realm_id=await q.realms.for_sign_in(session, body.client_id),
            )
            return kit._login_out(
                result, request, response, await kit._body_token_allowed(session, body.client_id)
            )

        @router.post("/mfa/verify")
        async def verify_mfa(
            body: sc.MfaVerifyIn,
            request: Request,
            response: Response,
            session: SessionDep,
            ctx: CtxDep,
        ) -> sc.LoginOut | sc.MfaRequiredOut:
            result = await q.mfa.complete_login(
                session,
                ticket=body.ticket,
                code=body.code,
                webauthn=body.webauthn,
                ctx=dataclasses.replace(ctx, device=device_of(request, body.device_id) or ctx.device),
            )
            return kit._login_out(
                result, request, response, await kit._body_token_allowed(session, body.client_id)
            )

        @router.post("/refresh")
        async def refresh(
            request: Request, session: SessionDep, ctx: CtxDep, body: sc.RefreshIn | None = None
        ) -> Response:
            refresh_name, _ = kit._names(request)
            token = body.refresh_token if (kit._body and body and body.refresh_token) else None
            from_body = token is not None  # a token sent in the body is rotated into the body
            if token is None:
                token = request.cookies.get(refresh_name)
                if token and not kit._csrf_ok(request):
                    raise Forbidden("csrf_failed")
            try:
                if not token:
                    raise InvalidToken()
                pair = await q.sessions.refresh(session, token, ctx=ctx)
            except InvalidToken as exc:
                failed = JSONResponse(
                    {"error": {"code": exc.code}},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                )
                kit._clear_cookies(request, failed)
                return failed
            out = sc.LoginOut(
                access_token=pair.access_token,
                expires_in=pair.expires_in,
                refresh_token=pair.refresh_token if from_body else None,
            )
            reply = JSONResponse(out.model_dump(mode="json"), headers={"Cache-Control": "no-store"})
            kit._set_cookies(request, reply, pair.refresh_token)
            return reply

        @router.post("/logout", status_code=204)
        async def logout(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
            refresh_name, _ = kit._names(request)
            cookie = request.cookies.get(refresh_name)
            if cookie and not kit._csrf_ok(request):
                raise Forbidden("csrf_failed")
            if cookie:
                await q.sessions.logout_by_refresh_token(session, cookie, ctx=ctx)
            else:
                header = request.headers.get("authorization", "")
                if header.lower().startswith("bearer "):
                    try:
                        principal = await q.authenticate(session, header[7:], ctx=ctx)
                        await q.sessions.logout(session, principal, ctx=ctx)
                    except InvalidToken:
                        pass  # already signed out
            reply = Response(status_code=204, headers={"Clear-Site-Data": '"cache", "storage"'})
            kit._clear_cookies(request, reply)
            return reply

        # --- single sign-on (OpenID Connect) ---

        def site(path: str) -> str:
            return (q.config.public_url or "").rstrip("/") + path

        @router.get("/sso/{slug}/login")
        async def sso_login(
            slug: str,
            request: Request,
            session: SessionDep,
            invite: Annotated[str | None, Query(max_length=512)] = None,
            next: Annotated[str | None, Query(max_length=512)] = None,
        ) -> Response:
            """Send the browser to the identity provider. `invite` is a registration token for
            someone who has no account yet; `next` is a path on this site to return to."""
            try:
                url, cookie = await q.sso.begin_login(session, slug, invite=invite, next_path=next)
            except AuthError as exc:
                return RedirectResponse(site(f"/login?error={exc.code}"), status_code=302)
            reply = RedirectResponse(url, status_code=302)
            kit._set_sso_cookie(request, reply, cookie)
            return reply

        @router.get("/sso/{slug}/callback")
        async def sso_callback(
            slug: str,
            request: Request,
            session: SessionDep,
            ctx: CtxDep,
            code: Annotated[str | None, Query(max_length=2048)] = None,
            state: Annotated[str | None, Query(max_length=512)] = None,
            error: Annotated[str | None, Query(max_length=512)] = None,
        ) -> Response:
            cookie = request.cookies.get(kit._sso_cookie_name(request))
            try:
                if error:  # the provider refused (the person said no, for example)
                    raise SsoFailed()
                result = await q.sso.handle_callback(
                    session, slug, code=code, state=state, state_cookie=cookie, ctx=ctx
                )
            except AuthError as exc:
                failed = RedirectResponse(site(f"/login?error={exc.code}"), status_code=302)
                kit._clear_sso_cookie(request, failed)
                return failed
            reply = RedirectResponse(site(result.redirect_to), status_code=302)
            kit._clear_sso_cookie(request, reply)
            if result.tokens is not None:  # the page then calls /auth/refresh for an access token
                kit._set_cookies(request, reply, result.tokens.refresh_token)
            return reply

        @router.post("/sso/{slug}/backchannel-logout")
        async def sso_backchannel_logout(
            slug: str, request: Request, session: SessionDep, ctx: CtxDep
        ) -> Response:
            """The identity provider calls this when someone signs out there (form field
            `logout_token`). No browser, no cookies, no CSRF: the signed token is the proof."""
            fields = parse_qs((await read_capped(request, q.config.max_body_bytes)).decode(errors="replace"))
            token = (fields.get("logout_token") or [""])[0]
            try:
                await q.sso.backchannel_logout(session, slug, token, ctx=ctx)
            except AuthError:
                return JSONResponse(
                    {"error": "invalid_request"},
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            return Response(status_code=200, headers={"Cache-Control": "no-store"})

        @router.post("/sso/{slug}/step-up")
        async def sso_step_up(
            slug: str,
            request: Request,
            principal: UserSession,
            session: SessionDep,
            next: str | None = None,
        ) -> JSONResponse:
            """For an account with no password: re-authenticate at the identity provider. The
            page navigates to `url`; coming back marks this session as freshly verified."""
            forbid_impersonated(principal)
            url, cookie = await q.sso.begin_step_up(session, principal, slug, next_path=next)
            reply = JSONResponse({"url": url})
            kit._set_sso_cookie(request, reply, cookie)
            return reply

        @router.post("/sso/{slug}/link")
        async def sso_link(
            slug: str,
            request: Request,
            principal: UserSession,
            session: SessionDep,
            next: str | None = None,
        ) -> JSONResponse:
            """Attach an identity provider to the signed-in account (needs a fresh step-up). The
            page navigates to `url`; coming back links the identity the person signs in with."""
            forbid_impersonated(principal)
            url, cookie = await q.sso.begin_link(session, principal, slug, next_path=next)
            reply = JSONResponse({"url": url})
            kit._set_sso_cookie(request, reply, cookie)
            return reply

        # --- OpenID Connect provider (off unless oidc_provider_enabled) ---

        def oidc_error(exc: OidcError) -> JSONResponse:
            headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}
            if exc.status == 401:
                headers["WWW-Authenticate"] = 'Basic realm="qauth"'
            body = {"error": exc.error}
            if exc.description:
                body["error_description"] = exc.description
            return JSONResponse(body, status_code=exc.status, headers=headers)

        @router.get("/oidc/.well-known/openid-configuration", response_model=sc.DiscoveryOut)
        async def oidc_discovery(response: Response) -> dict[str, Any]:
            public_cache(response)
            base = site("") + kit.prefix
            return q.oidc.discovery(
                q.oidc_issuer,
                {
                    "authorization_endpoint": f"{base}/oidc/authorize",
                    "token_endpoint": f"{base}/oidc/token",
                    "userinfo_endpoint": f"{base}/oidc/userinfo",
                    "revocation_endpoint": f"{base}/oidc/revoke",
                    "end_session_endpoint": f"{base}/oidc/logout",
                    "jwks_uri": f"{base}/jwks",
                },
            )

        @router.get(
            "/oidc/realms/{realm_id}/.well-known/openid-configuration", response_model=sc.DiscoveryOut
        )
        async def oidc_realm_discovery(
            realm_id: uuid.UUID, session: SessionDep, response: Response
        ) -> dict[str, Any]:
            """Discovery for the apps of one pool: its own issuer and key set, the same endpoints."""
            if realm_id != INSTANCE_REALM_ID:
                await q.realms.get(session, realm_id)
            public_cache(response)
            base = site("") + kit.prefix
            return q.oidc.discovery(
                q.oidc.issuer_for(q.oidc_issuer, realm_id),
                {
                    "authorization_endpoint": f"{base}/oidc/authorize",
                    "token_endpoint": f"{base}/oidc/token",
                    "userinfo_endpoint": f"{base}/oidc/userinfo",
                    "revocation_endpoint": f"{base}/oidc/revoke",
                    "end_session_endpoint": f"{base}/oidc/logout",
                    "jwks_uri": f"{base}/jwks/{realm_id}",
                },
            )

        async def authorize_with(
            request: Request, session: AsyncSession, params: dict[str, str]
        ) -> Response:
            refresh_name, _ = kit._names(request)
            cookie = request.cookies.get(refresh_name)
            who = await q.sessions.peek_refresh(session, cookie) if cookie else None
            try:
                result = await q.oidc.authorize(session, params, who)
            except AuthError as exc:
                if isinstance(exc, OidcError):
                    return oidc_error(exc)
                raise
            if result.kind == "error":
                assert result.error is not None
                return oidc_error(result.error)
            if result.kind in ("login", "enroll", "upgrade"):
                # a POSTed request comes back as the same request in the query (the form is gone)
                here = request.url.path + ("?" + urlencode(params) if params else "")
                project = quote(params.get("client_id", ""), safe="")
                # the person's authenticator for that project lives inside the project
                target = {
                    "login": f"/login?client_id={project}",
                    "enroll": f"/p/{project}/two-step?notice=app_mfa",
                    "upgrade": f"/p/{project}/two-step?notice=app_aal",
                }[result.kind]
                sep = "&" if "?" in target else "?"
                return RedirectResponse(
                    site(f"{target}{sep}next={quote(here, safe='')}"), status_code=302
                )
            return RedirectResponse(
                result.url, status_code=302, headers={"Cache-Control": "no-store"}
            )

        @router.get("/oidc/authorize")
        async def oidc_authorize(request: Request, session: SessionDep) -> Response:
            """Where a product sends the browser. Whoever is signed in here (the refresh cookie,
            read without using it up) is vouched for; otherwise the person signs in first and
            comes back to this same address."""
            return await authorize_with(request, session, dict(request.query_params))

        @router.post("/oidc/authorize")
        async def oidc_authorize_post(request: Request, session: SessionDep) -> Response:
            """The same request sent as a form (OIDC Core 3.1.2.1 requires both)."""
            form = {
                k: v[0]
                for k, v in parse_qs(
                    (await read_capped(request, q.config.max_body_bytes)).decode(errors="replace")
                ).items()
            }
            return await authorize_with(request, session, form)

        async def oidc_form(request: Request) -> tuple[dict[str, str], tuple[str, str] | None]:
            """The form a client posts to the token or revocation endpoint, and its Basic login."""
            form = {
                k: v[0]
                for k, v in parse_qs((await read_capped(request, q.config.max_body_bytes)).decode(errors="replace")).items()
            }
            basic = None
            header = request.headers.get("authorization", "")
            if header.lower().startswith("basic "):
                try:
                    user, _, secret = base64.b64decode(header[6:]).decode().partition(":")
                    basic = (unquote(user), unquote(secret))
                except ValueError:
                    raise OidcError("invalid_client", status=401) from None
            return form, basic

        @router.post("/oidc/token")
        async def oidc_token(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
            try:
                form, basic = await oidc_form(request)
                tokens = await q.oidc.exchange(
                    session, form, basic=basic, issuer=q.oidc_issuer, ctx=ctx
                )
            except OidcError as exc:
                return oidc_error(exc)
            except AuthError as exc:  # any other refusal still answers in the OAuth shape
                kind = "server_error" if exc.status >= 500 else "invalid_request"
                return oidc_error(OidcError(kind, exc.code, status=exc.status))
            return JSONResponse(tokens, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

        @router.post("/oidc/revoke")
        async def oidc_revoke(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
            """An app withdraws one of its refresh tokens (RFC 7009). `200` with no body, also for
            a token that is not known."""
            try:
                form, basic = await oidc_form(request)
                await q.oidc.revoke(session, form, basic=basic, ctx=ctx)
            except OidcError as exc:
                return oidc_error(exc)
            except AuthError as exc:
                kind = "server_error" if exc.status >= 500 else "invalid_request"
                return oidc_error(OidcError(kind, exc.code, status=exc.status))
            return Response(status_code=200, headers={"Cache-Control": "no-store"})

        async def logout_with(
            request: Request, session: AsyncSession, ctx: RequestContext, params: dict[str, str]
        ) -> Response:
            refresh_name, _ = kit._names(request)
            cookie = request.cookies.get(refresh_name)
            browser = await q.sessions.peek_refresh(session, cookie) if cookie else None
            try:
                target = await q.oidc.end_session(session, params, browser=browser, ctx=ctx)
            except OidcError as exc:
                return oidc_error(exc)
            except AuthError as exc:
                kind = "server_error" if exc.status >= 500 else "invalid_request"
                return oidc_error(OidcError(kind, exc.code, status=exc.status))
            reply = RedirectResponse(
                target or site("/login?notice=signed_out"),
                status_code=302,
                headers={"Cache-Control": "no-store"},
            )
            kit._clear_cookies(request, reply)
            return reply

        @router.get("/oidc/logout")
        async def oidc_logout(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
            """RP-initiated logout: an app sends the browser here with its `id_token_hint` to sign
            the person out. Then the browser goes back to the app's registered address."""
            return await logout_with(request, session, ctx, dict(request.query_params))

        @router.post("/oidc/logout")
        async def oidc_logout_post(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
            """The same, sent as a form."""
            params = {
                k: v[0]
                for k, v in parse_qs(
                    (await read_capped(request, q.config.max_body_bytes)).decode(errors="replace")
                ).items()
            }
            return await logout_with(request, session, ctx, params)

        async def userinfo_with(request: Request, session: AsyncSession) -> Response:
            header = request.headers.get("authorization", "")
            try:
                info = await q.oidc.userinfo(
                    session, header[7:] if header.lower().startswith("bearer ") else ""
                )
            except InvalidToken:
                return JSONResponse(
                    {"error": "invalid_token"},
                    status_code=401,
                    headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
                )
            return JSONResponse(info, headers={"Cache-Control": "no-store"})

        @router.get("/oidc/userinfo")
        async def oidc_userinfo(request: Request, session: SessionDep) -> Response:
            return await userinfo_with(request, session)

        @router.post("/oidc/userinfo")
        async def oidc_userinfo_post(request: Request, session: SessionDep) -> Response:
            return await userinfo_with(request, session)

        # --- email flows (404 `not_available` unless email is set up) ---

        @router.post("/verify-email", status_code=204)
        async def verify_email(body: sc.TokenIn, session: SessionDep, ctx: CtxDep) -> Response:
            await q.recovery.verify_email(session, body.token, ctx=ctx)
            return Response(status_code=204)

        @router.post("/forgot-password", status_code=202)
        async def forgot_password(
            body: sc.ForgotIn, session: SessionDep, ctx: CtxDep, background: BackgroundTasks
        ) -> sc.StatusOut:
            job = await q.recovery.forgot_password_check(
                session,
                body.email,
                ctx=ctx,
                realm_id=await q.realms.for_sign_in(session, body.client_id),
                client_id=body.client_id,
            )

            async def finish() -> None:  # the account lookup and mail run after the answer
                try:
                    async with q.session_factory() as later:
                        await q.recovery.forgot_password_send(later, job)
                except Exception as exc:  # noqa: BLE001
                    # PRIV-302: the class only; a traceback can carry the SQL parameters (the address)
                    log.error("forgot-password work failed (%s)", type(exc).__name__)

            background.add_task(finish)
            return sc.StatusOut()  # the same answer, in the same time, whether or not it exists

        @router.post("/reset-password", status_code=204)
        async def reset_password(body: sc.ResetIn, session: SessionDep, ctx: CtxDep) -> Response:
            await q.recovery.reset_password(session, body.token, body.new_password, ctx=ctx)
            return Response(status_code=204)

        @router.post("/confirm-email-change", status_code=204)
        async def confirm_email_change(
            body: sc.TokenIn, session: SessionDep, ctx: CtxDep
        ) -> Response:
            await q.recovery.confirm_email_change(session, body.token, ctx=ctx)
            return Response(status_code=204)

        # --- the signed-in person ---

        @router.get("/me")
        async def me(principal: Authenticated, session: SessionDep) -> sc.MeOut:
            user = await q.accounts.get(session, principal.user_id)
            assignments = await q.rbac.list_assignments(session, user_id=user.id)
            if principal.kind == "token" and not matches(
                principal.scopes or frozenset(), "qauth.profile.read"
            ):
                # SEC-335: a narrow API token learns who it belongs to only by id: no address,
                # name, flags or roles of its owner. `*`, `qauth.*` and `qauth.profile.read` see all.
                return sc.MeOut(
                    kind=principal.kind,
                    user=sc.UserOut(
                        id=user.id, email="", display_name="", is_admin=False,
                        mfa_enabled=False, must_change_password=False,
                    ),
                    restricted=principal.restricted,
                    roles=[],
                    step_up_fresh=False,
                )
            return sc.MeOut(
                kind=principal.kind,
                user=_user_out(user),
                restricted=principal.restricted,
                roles=[
                    {"role": a.role, "scope_type": a.scope_type, "scope_id": a.scope_id}
                    for a in assignments
                ],
                step_up_fresh=q.stepup.is_fresh(principal),
                aal=principal.aal,
                aal_possible=2 if principal.mfa_enabled else 1,
                impersonator_id=principal.impersonator_id,
                password_rules=sc.PasswordRulesOut(
                    **(await q.realms.password_rules(session, user.realm_id)).as_dict()
                ),
            )

        @router.post("/logout-all", status_code=204)
        async def logout_all(principal: UserSession, session: SessionDep, ctx: CtxDep) -> Response:
            await q.sessions.logout_all(session, principal, ctx=ctx)
            return Response(status_code=204, headers={"Clear-Site-Data": '"cache", "storage"'})

        @router.get("/sessions")
        async def list_sessions(principal: UserSession, session: SessionDep) -> list[sc.SessionOut]:
            rows = await q.sessions.list_sessions(session, principal.user_id)
            return [
                sc.SessionOut(
                    id=r.id,
                    created_at=r.created_at,
                    last_seen_at=r.last_seen_at,
                    user_agent=r.user_agent,
                    ip=r.ip,
                    current=r.id == principal.session_id,
                )
                for r in rows
            ]

        @router.delete("/sessions/{session_id}", status_code=204)
        async def revoke_session(
            session_id: uuid.UUID, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> Response:
            await q.sessions.revoke_session(session, principal, session_id, ctx=ctx)
            return Response(status_code=204)

        @router.post("/change-password", status_code=204)
        async def change_password(
            body: sc.ChangePasswordIn, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> Response:
            await q.credentials.change_password(
                session,
                principal,
                current_password=body.current_password,
                new_password=body.new_password,
                mfa_code=body.mfa_code,
                ctx=ctx,
            )
            return Response(status_code=204)

        @router.post("/resend-verification", status_code=202)
        async def resend_verification(principal: UserSession, session: SessionDep) -> sc.StatusOut:
            user = await q.accounts.get(session, principal.user_id)
            # one mail a minute per person: each call adds a token row and an outbox row
            if await q.stores.ephemeral.claim(
                session, f"resend-verification:{user.id.hex}", ttl=60, now=q.clock()
            ):
                await q.recovery.send_verification(session, user)
            await session.commit()
            return sc.StatusOut()

        @router.post("/email-change", status_code=202)
        async def email_change(
            body: sc.EmailChangeIn, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> sc.StatusOut:
            await q.recovery.request_email_change(
                session,
                principal,
                new_email=body.new_email,
                password=body.password,
                mfa_code=body.mfa_code,
                ctx=ctx,
            )
            return sc.StatusOut()

        @router.get("/me/export")
        async def export_me(
            principal: UserSession, session: SessionDep, ctx: CtxDep, response: Response
        ) -> sc.UserExportOut:
            """Everything qauth holds about the caller, as JSON."""
            forbid_impersonated(principal)
            q.stepup.require(principal)  # the export holds everything about the person
            data = await q.privacy.export_user(session, principal.user_id)
            q.audit.write(
                session,
                Events.DATA_EXPORTED,
                actor=Actor.of(principal),
                ctx=ctx,
                target_type="user",
                target_id=str(principal.user_id),
                details={"kind": "user_data", "self": True},
            )
            await session.commit()
            response.headers["Cache-Control"] = "no-store"  # everything about the person: never kept by a cache
            return sc.UserExportOut(**data)

        @router.post("/me/delete", status_code=204)
        @router.delete("/me", status_code=204)
        async def delete_me(
            body: sc.DeleteAccountIn,
            request: Request,
            principal: UserSession,
            session: SessionDep,
            ctx: CtxDep,
        ) -> Response:
            """Erase my own account (password, and an MFA code if enabled). `POST /me/delete` is
            the same call for clients and proxies that drop the body of a DELETE (API-012)."""
            q.stepup.require(principal)  # a fresh step-up, on top of the password
            await q.privacy.delete_self(
                session, principal, password=body.password, mfa_code=body.mfa_code, ctx=ctx
            )
            reply = Response(status_code=204)
            kit._clear_cookies(request, reply)
            return reply

        @router.post("/impersonation/stop", status_code=204)
        async def stop_impersonation(
            principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> Response:
            """End the support session you are in (it also ends by itself at its time limit)."""
            await q.impersonation.stop(session, principal, ctx=ctx)
            return Response(status_code=204)

        @router.post("/step-up")
        async def step_up(
            body: sc.StepUpIn, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> sc.StepUpOut:
            at = await q.stepup.perform(
                session,
                principal,
                password=body.password,
                mfa_code=body.mfa_code,
                ctx=ctx,
                webauthn_state=body.webauthn_state,
                webauthn=body.webauthn,
            )
            return sc.StepUpOut(step_up_at=at, valid_for=q.config.step_up_ttl)

        # --- MFA ---

        @router.post("/mfa/enroll")
        async def mfa_enroll(principal: UserSession, session: SessionDep) -> sc.EnrollOut:
            forbid_impersonated(principal)
            q.stepup.require(principal)  # a stolen session must not plant its own authenticator
            start = await q.mfa.begin_enrollment(session, principal)
            return sc.EnrollOut(secret=start.secret, uri=start.uri)

        @router.post("/mfa/confirm")
        async def mfa_confirm(
            body: sc.CodeIn, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> sc.RecoveryCodesOut:
            forbid_impersonated(principal)
            q.stepup.require(principal)
            codes = await q.mfa.confirm_enrollment(session, principal, body.code, ctx=ctx)
            return sc.RecoveryCodesOut(recovery_codes=codes)

        @router.post("/mfa/recovery-codes")
        async def mfa_recovery_codes(
            body: sc.CodeIn, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> sc.RecoveryCodesOut:
            codes = await q.mfa.regenerate_recovery_codes(
                session, principal, code=body.code, ctx=ctx
            )
            return sc.RecoveryCodesOut(recovery_codes=codes)

        @router.post("/mfa/disable", status_code=204)
        async def mfa_disable(
            body: sc.DisableMfaIn, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> Response:
            await q.mfa.disable(session, principal, password=body.password, code=body.code, ctx=ctx)
            return Response(status_code=204)

        # --- the projects a person belongs to, and their authenticator for each ---

        @router.get("/projects")
        async def my_projects(principal: UserSession, session: SessionDep) -> list[sc.ProjectOut]:
            items = await q.projects.projects_of(
                session, principal.user_id, include_all=principal.is_admin
            )
            scopes = [Scope("project", item["client_id"]) for item in items]
            can_manage = await q.rbac.can_many(session, principal, "qauth.settings.manage", scopes)
            return [
                sc.ProjectOut(**item, can_manage=can_manage[scope])
                for item, scope in zip(items, scopes, strict=True)
            ]

        @router.get("/projects/{client_id}/mfa")
        async def project_mfa_status(
            client_id: str, principal: UserSession, session: SessionDep
        ) -> sc.ProjectMfaStatusOut:
            return sc.ProjectMfaStatusOut(
                **await q.project_mfa.status(session, principal, client_id)
            )

        @router.post("/projects/{client_id}/mfa/enroll")
        async def project_mfa_enroll(
            client_id: str, principal: UserSession, session: SessionDep
        ) -> sc.EnrollOut:
            """A new authenticator for one project: its own secret, so its own QR code."""
            forbid_impersonated(principal)
            q.stepup.require(principal)  # SEC-114: a stolen session must not plant an authenticator
            secret, uri = await q.project_mfa.begin(session, principal, client_id)
            return sc.EnrollOut(secret=secret, uri=uri)

        @router.post("/projects/{client_id}/mfa/confirm")
        async def project_mfa_confirm(
            client_id: str,
            body: sc.CodeIn,
            principal: UserSession,
            session: SessionDep,
            ctx: CtxDep,
        ) -> sc.RecoveryCodesOut:
            forbid_impersonated(principal)
            q.stepup.require(principal)  # SEC-114
            codes = await q.project_mfa.confirm(session, principal, client_id, body.code, ctx=ctx)
            return sc.RecoveryCodesOut(recovery_codes=codes)

        @router.post("/projects/{client_id}/mfa/verify", status_code=204)
        async def project_mfa_verify(
            client_id: str,
            body: sc.CodeIn,
            principal: UserSession,
            session: SessionDep,
            ctx: CtxDep,
        ) -> Response:
            """Pass the project's second step in this session (a code or a recovery code)."""
            await q.project_mfa.verify(session, principal, client_id, body.code, ctx=ctx)
            return Response(status_code=204)

        @router.post("/projects/{client_id}/mfa/disable", status_code=204)
        async def project_mfa_disable(
            client_id: str,
            body: sc.CodeIn,
            principal: UserSession,
            session: SessionDep,
            ctx: CtxDep,
        ) -> Response:
            q.stepup.require(principal)
            await q.project_mfa.disable(session, principal, client_id, body.code, ctx=ctx)
            return Response(status_code=204)

        # --- security keys (WebAuthn) ---

        @router.get("/webauthn")
        async def list_keys(principal: UserSession, session: SessionDep) -> list[sc.WebAuthnKeyOut]:
            return [
                sc.WebAuthnKeyOut(
                    id=k.id,
                    name=k.name,
                    passkey=k.passkey,
                    created_at=k.created_at,
                    last_used_at=k.last_used_at,
                )
                for k in await q.passkeys.credentials(session, principal.user_id)
            ]

        @router.post("/webauthn/register-options")
        async def key_register_options(
            principal: UserSession, session: SessionDep, passkey: bool = False
        ) -> sc.WebAuthnStateOut:
            """Needs a fresh step-up. The page passes `options` to `navigator.credentials.create()`
            and sends the result back with `state`. `passkey=true` asks for a passkey, which can
            sign the person in on its own."""
            options, state = await q.passkeys.registration_options(
                session, principal, passkey=passkey
            )
            return sc.WebAuthnStateOut(options=options, state=state)

        @router.post("/webauthn/register", status_code=201)
        async def key_register(
            body: sc.WebAuthnRegisterIn, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> sc.WebAuthnRegisterOut:
            done = await q.passkeys.register(
                session,
                principal,
                state=body.state,
                credential=body.credential,
                name=body.name,
                passkey=body.passkey,
                ctx=ctx,
            )
            return sc.WebAuthnRegisterOut(id=done.id, recovery_codes=done.recovery_codes)

        @router.post("/webauthn/assertion-options")
        async def key_assertion_options(
            principal: UserSession, session: SessionDep
        ) -> sc.WebAuthnStateOut:
            """For step-up with a key: options for `navigator.credentials.get()` and a state."""
            options, state = await q.passkeys.assertion_state(session, principal)
            return sc.WebAuthnStateOut(options=options, state=state)

        @router.delete("/webauthn/{key_id}", status_code=204)
        async def key_remove(
            key_id: uuid.UUID, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> Response:
            await q.passkeys.remove(session, principal, key_id, ctx=ctx)
            return Response(status_code=204)

        # --- invitations (permission qauth.invitation.manage) ---

        def invitation_out(inv: Any, token: str | None = None) -> sc.InvitationOut:
            return sc.InvitationOut(
                id=inv.id,
                role=inv.role,
                scope_type=inv.scope_type,
                scope_id=inv.scope_id,
                make_admin=inv.make_admin,
                administrator=inv.project_admin,
                project=inv.project,
                email=inv.email,
                expires_at=inv.expires_at,
                max_uses=inv.max_uses,
                uses=inv.uses,
                revoked=inv.revoked_at is not None,
                token=token,
            )

        @router.get("/invitations")
        async def list_invitations(
            principal: Inviter,
            session: SessionDep,
            active_only: bool = False,
            limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 1000,
            offset: Annotated[int, Query(ge=0)] = 0,
        ) -> list[sc.InvitationOut]:
            return [
                invitation_out(i)
                for i in await q.invitations.list(
                    session, active_only=active_only, limit=limit, offset=offset, instance_only=True
                )
            ]

        @router.post("/invitations", status_code=201)
        async def create_invitation(
            body: sc.InvitationIn, principal: Inviter, session: SessionDep, ctx: CtxDep
        ) -> sc.InvitationOut:
            if body.project or body.scope_type == "project":
                # an app invites its own people (and their administrators) from its own page, and
                # keeps its own roles
                raise AuthError("invalid_invitation_scope", status=422)
            scope = Scope(body.scope_type, body.scope_id)
            if body.make_admin:
                if not principal.is_admin:
                    raise Forbidden("cannot_grant_more_than_you_hold")
                q.stepup.require(principal)  # minting an administrator: a person, freshly confirmed
            if body.role and not await q.rbac.may_grant(session, principal, body.role, scope):
                raise Forbidden("cannot_grant_more_than_you_hold")
            if body.role:
                # SEC-141: handing out a role by link is as weighty as assigning it: a fresh
                # step-up, and a link for many people must name its address (or be single-use)
                q.stepup.require(principal)
                if body.email is None and body.max_uses > 1:
                    raise AuthError("role_invitation_needs_address_or_single_use", status=422)
            inv, token = await q.invitations.create(
                session,
                role=body.role,
                scope_type=body.scope_type,
                scope_id=body.scope_id,
                make_admin=body.make_admin,
                email=body.email,
                ttl_days=body.ttl_days,
                max_uses=body.max_uses,
                project=body.project,
                send_email=body.send_email,
                actor=Actor.of(principal),
                ctx=ctx,
            )
            # an emailed invitation reaches only its mailbox: the creator never sees the link
            return invitation_out(inv, None if inv.emailed else token)

        @router.post("/invitations/bulk", status_code=201)
        async def create_invitations_bulk(
            body: sc.BulkInvitationIn, principal: Inviter, session: SessionDep, ctx: CtxDep
        ) -> sc.BulkInvitationOut:
            """Invite many people at once, each by their own single-use link bound to their address.
            Administrators are never made this way."""
            if body.scope_type == "project":
                raise AuthError("invalid_invitation_scope", status=422)
            scope = Scope(body.scope_type, body.scope_id)
            if body.role and not await q.rbac.may_grant(session, principal, body.role, scope):
                raise Forbidden("cannot_grant_more_than_you_hold")
            results = await q.invitations.create_many(
                session,
                sc.bulk_addresses(body),
                role=body.role,
                scope_type=body.scope_type,
                scope_id=body.scope_id,
                ttl_days=body.ttl_days,
                send_email=body.send_email,
                actor=Actor.of(principal),
                ctx=ctx,
            )
            return sc.bulk_out(results)

        @router.delete("/invitations/{invitation_id}", status_code=204)
        async def revoke_invitation(
            invitation_id: uuid.UUID, principal: Inviter, session: SessionDep, ctx: CtxDep
        ) -> Response:
            await q.invitations.revoke(
                session,
                invitation_id,
                actor=Actor.of(principal),
                ctx=ctx,
                instance_only=True,  # SEC-108: an app's invitations are revoked from the app's page
            )
            return Response(status_code=204)

        # --- API tokens ---

        def token_out(row: Any, token: str | None = None) -> sc.ApiTokenOut:
            return sc.ApiTokenOut(
                id=row.id,
                name=row.name,
                prefix=row.prefix,
                scopes=list(row.scopes),
                bound_scope_type=row.bound_scope_type,
                bound_scope_id=row.bound_scope_id,
                expires_at=row.expires_at,
                last_used_at=row.last_used_at,
                token=token,
            )

        @router.get("/api-tokens")
        async def list_api_tokens(
            principal: UserSession, session: SessionDep
        ) -> list[sc.ApiTokenOut]:
            return [token_out(t) for t in await q.api_tokens.list(session, principal.user_id)]

        @router.post("/api-tokens", status_code=201)
        async def create_api_token(
            body: sc.ApiTokenIn, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> sc.ApiTokenOut:
            q.stepup.require(principal)  # a stolen session must not mint a long-lived credential
            bound = (
                Scope(body.bound_scope_type, body.bound_scope_id or "")
                if body.bound_scope_type
                else None
            )
            row, token = await q.api_tokens.create(
                session,
                principal,
                name=body.name,
                scopes=body.scopes,
                bound_scope=bound,
                expires_in_days=body.expires_in_days,
                ctx=ctx,
            )
            return token_out(row, token)

        @router.delete("/api-tokens/{token_id}", status_code=204)
        async def revoke_api_token(
            token_id: uuid.UUID, principal: UserSession, session: SessionDep, ctx: CtxDep
        ) -> Response:
            await q.api_tokens.revoke(session, principal, token_id, ctx=ctx)
            return Response(status_code=204)

        from .admin import build_admin_router

        admin_router, history_router = build_admin_router(self)
        router.include_router(admin_router)
        router.include_router(history_router)
        from .scim import build_scim_router

        router.include_router(build_scim_router(self))
        return router
