# SPDX-License-Identifier: Apache-2.0
"""Routes of kit: oidc (split out of kit.py, REPO-031)."""

import base64
import uuid
from typing import Annotated, Any
from urllib.parse import parse_qs, quote, unquote, urlencode

from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi import Query, Request, Response

from ..config import RequestContext
from ..errors import AuthError, InvalidToken
from ..federation.oidc_provider import OidcError
from ..federation.sso import SsoFailed
from ..identity.impersonation import forbid_impersonated
from ..models import INSTANCE_REALM_ID
from . import openapi_docs as od
from . import schemas as sc
from .net import read_capped


def install(d: Any) -> None:
    """Add these routes. `d` carries what the builder has made so far."""
    CtxDep = d.CtxDep
    SessionDep = d.SessionDep
    UserSession = d.UserSession
    kit = d.kit
    public_cache = d.public_cache
    q = d.q
    router = d.router

    # --- single sign-on (OpenID Connect) ---

    def site(path: str) -> str:
        return (q.config.public_url or "").rstrip("/") + path

    @router.get(
        "/sso/{slug}/login",
        status_code=302,
        responses=od.redirect("To the identity provider, or to /login with an error code."),
    )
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

    @router.get(
        "/sso/{slug}/callback",
        status_code=302,
        responses=od.redirect("Back into the app, or to /login with an error code."),
    )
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

    @router.post(
        "/sso/{slug}/backchannel-logout",
        openapi_extra=od.BACKCHANNEL_FORM,
        responses={
            400: {
                "description": "The logout token is not valid.",
                "content": {
                    "application/json": {
                        "schema": {"type": "object", "properties": {"error": {"type": "string"}}}
                    }
                },
            }
        },
    )
    async def sso_backchannel_logout(
        slug: str, request: Request, session: SessionDep, ctx: CtxDep
    ) -> Response:
        """The identity provider calls this when someone signs out there (form field
        `logout_token`). No browser, no cookies, no CSRF: the signed token is the proof."""
        fields = parse_qs(
            (await read_capped(request, q.config.max_body_bytes)).decode(errors="replace")
        )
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
        return RedirectResponse(result.url, status_code=302, headers={"Cache-Control": "no-store"})

    @router.get(
        "/oidc/authorize",
        status_code=302,
        responses={
            **od.redirect("To the app (code or error), or to sign in first."),
            400: od.OAUTH_ERROR,
        },
    )
    async def oidc_authorize(request: Request, session: SessionDep) -> Response:
        """Where a product sends the browser. Whoever is signed in here (the refresh cookie,
        read without using it up) is vouched for; otherwise the person signs in first and
        comes back to this same address."""
        return await authorize_with(request, session, dict(request.query_params))

    @router.post(
        "/oidc/authorize",
        status_code=302,
        openapi_extra=od.AUTHORIZE_FORM,
        responses={
            **od.redirect("To the app (code or error), or to sign in first."),
            400: od.OAUTH_ERROR,
        },
    )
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
            for k, v in parse_qs(
                (await read_capped(request, q.config.max_body_bytes)).decode(errors="replace")
            ).items()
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

    @router.post(
        "/oidc/token",
        openapi_extra=od.TOKEN_FORM,
        response_model=od.OidcTokenOut,
        response_model_exclude_unset=True,
        responses={400: od.OAUTH_ERROR, 401: od.OAUTH_ERROR},
    )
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

    @router.post(
        "/oidc/revoke",
        openapi_extra=od.REVOKE_FORM,
        responses={400: od.OAUTH_ERROR, 401: od.OAUTH_ERROR},
    )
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

    @router.get(
        "/oidc/logout",
        status_code=302,
        responses={**od.redirect("To the app, or to /login."), 400: od.OAUTH_ERROR},
    )
    async def oidc_logout(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
        """RP-initiated logout: an app sends the browser here with its `id_token_hint` to sign
        the person out. Then the browser goes back to the app's registered address."""
        return await logout_with(request, session, ctx, dict(request.query_params))

    @router.post(
        "/oidc/logout",
        status_code=302,
        openapi_extra=od.LOGOUT_FORM,
        responses={**od.redirect("To the app, or to /login."), 400: od.OAUTH_ERROR},
    )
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
