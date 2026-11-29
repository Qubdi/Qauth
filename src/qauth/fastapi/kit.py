# SPDX-License-Identifier: Apache-2.0
"""FastAPI integration: the auth router and the dependencies a product uses.

Note: no `from __future__ import annotations` here. FastAPI reads dependency annotations when the
function is defined, and these functions are built inside a class from per-instance objects.
"""

import hmac
import secrets
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi import APIRouter, Depends, FastAPI, Query, Request, Response

from ..app import Qauth
from ..audit import Actor
from ..authz import INSTANCE, Scope
from ..config import RequestContext
from ..errors import AuthError, Forbidden, InvalidToken
from ..identity.sessions import LoginResult
from ..principal import Principal
from . import schemas as sc
from .idempotency import Idempotency
from .idempotency import covers as idempotency_covers
from .kit_common import (  # noqa: F401  (the names this module has always offered)
    CSRF_HEADER,
    add_error_handlers,
    log,
    session_dependency,
)
from .kit_oidc import install as install_oidc
from .kit_person import install as install_person
from .kit_public import install as install_public
from .net import BodyLimit, NoStore, parse_networks, request_context
from .openapi_docs import ERROR_RESPONSES, refine_spec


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

    async def _bearer_is_live(self, token: str) -> bool:
        """Whether `token` is a live session or API token right now (SEC-438)."""
        async with self.q.session_factory() as session:
            try:
                await self.q.authenticate(session, token)
            except AuthError:
                return False
        return True

    def install(self, app: FastAPI) -> None:
        add_error_handlers(app, self.prefix)
        app.add_middleware(  # API-328; added first, so it is inside the body limit and reads a bounded body
            Idempotency,
            prefix=self.prefix,
            session_factory=self.q.session_factory,
            clock=self.q.clock,
            authenticate=self._bearer_is_live,
        )
        app.add_middleware(BodyLimit, limit=self.q.config.max_body_bytes, prefix=self.prefix)
        app.add_middleware(NoStore, prefix=self.prefix)
        app.include_router(self.router)
        original = app.openapi

        def openapi() -> dict[str, Any]:
            fresh = app.openapi_schema is None
            spec = original()
            if fresh:  # API-331, API-328: the generated spec is cached, so this runs once
                refine_spec(spec, self.prefix.rstrip("/"), idempotency_covers)
            return spec

        app.openapi = openapi  # type: ignore[method-assign]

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

    async def _origin_ok(
        self, request: Request, session: AsyncSession, client_id: str | None
    ) -> None:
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
        if origin is not None and origin not in await self.q.projects.origins_of(
            session, client_id
        ):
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

        router = APIRouter(
            prefix=self.prefix,
            tags=["auth"],
            dependencies=[Depends(no_store)],
            responses=ERROR_RESPONSES,
        )
        can_invite = self.require("qauth.invitation.manage")
        Inviter = Annotated[Principal, Depends(can_invite)]
        # --- public: routes are in kit_public.py ---
        d = SimpleNamespace(CtxDep=CtxDep, SessionDep=SessionDep, kit=kit, q=q, router=router)
        install_public(d)
        public_cache = d.public_cache
        # --- oidc: routes are in kit_oidc.py ---
        d = SimpleNamespace(
            CtxDep=CtxDep,
            SessionDep=SessionDep,
            UserSession=UserSession,
            kit=kit,
            public_cache=public_cache,
            q=q,
            router=router,
        )
        install_oidc(d)
        # --- person: routes are in kit_person.py ---
        d = SimpleNamespace(
            Authenticated=Authenticated,
            CtxDep=CtxDep,
            SessionDep=SessionDep,
            UserSession=UserSession,
            kit=kit,
            q=q,
            router=router,
        )
        install_person(d)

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
            if body.role:
                q.stepup.require(principal)  # SEC-141: as for a single invitation that names a role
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
