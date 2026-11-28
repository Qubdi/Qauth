# SPDX-License-Identifier: Apache-2.0
"""Routes of kit: public (split out of kit.py, REPO-031)."""

import base64
import dataclasses
import time
import uuid
from typing import Annotated, Any
from urllib.parse import unquote

from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi import Query, Request, Response

from ..config import RequestContext
from ..errors import Forbidden, InvalidToken
from ..models import INSTANCE_REALM_ID, Invitation
from ..tokens import hash_token
from . import schemas as sc
from .kit_common import (
    _user_out,
)
from .net import device_of


def install(d: Any) -> None:
    """Add these routes. `d` carries what the builder has made so far."""
    CtxDep = d.CtxDep
    SessionDep = d.SessionDep
    kit = d.kit
    q = d.q
    router = d.router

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
            privacy_url=cfg.privacy_url,
            terms_url=cfg.terms_url,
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

    @router.get(
        "/health", responses={503: {"model": sc.StatusOut, "description": "The database is down."}}
    )
    async def health(session: SessionDep, response: Response) -> sc.StatusOut:
        """For load balancers: ok or down (503); Redis trouble is shown to admins only."""
        if await q.ops.status(session) == "down":
            response.status_code = 503
            return sc.StatusOut(status="down")
        return sc.StatusOut()  # degraded detail is for admins (/admin/health)

    @router.post("/introspect", response_model=sc.IntrospectOut, response_model_exclude_unset=True)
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
        project = await q.introspection.check_caller(session, presented, ctx, client_id=client_id)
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
    async def passkey_options(
        body: sc.PasskeyOptionsIn, session: SessionDep
    ) -> sc.WebAuthnStateOut:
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

    d.public_cache = public_cache
