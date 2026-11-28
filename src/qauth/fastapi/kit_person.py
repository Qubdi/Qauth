# SPDX-License-Identifier: Apache-2.0
"""Routes of kit: person (split out of kit.py, REPO-031)."""

import uuid
from typing import Any

from fastapi import BackgroundTasks, Request, Response

from ..audit import Actor, Events
from ..authz import Scope
from ..errors import AuthError
from ..identity.impersonation import forbid_impersonated
from ..tenancy.rbac import matches
from . import schemas as sc
from .kit_common import (
    _user_out,
    log,
)


def install(d: Any) -> None:
    """Add these routes. `d` carries what the builder has made so far."""
    Authenticated = d.Authenticated
    CtxDep = d.CtxDep
    SessionDep = d.SessionDep
    UserSession = d.UserSession
    kit = d.kit
    q = d.q
    router = d.router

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
    async def confirm_email_change(body: sc.TokenIn, session: SessionDep, ctx: CtxDep) -> Response:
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
                    id=user.id,
                    email="",
                    display_name="",
                    is_admin=False,
                    mfa_enabled=False,
                    must_change_password=False,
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

    @router.patch("/me")
    async def update_me(
        body: sc.ProfileIn, principal: UserSession, session: SessionDep, ctx: CtxDep
    ) -> sc.UserOut:
        """Correct my own display name (PRIV-312): the same limits as at sign-up. A support
        session cannot change it, and a person may do it once every few seconds."""
        forbid_impersonated(principal)
        if not await q.stores.ephemeral.claim(
            session, f"profile-edit:{principal.user_id.hex}", ttl=5, now=q.clock()
        ):
            raise AuthError("rate_limited", status=429, retry_after=5)
        user = await q.accounts.update_profile(
            session,
            principal.user_id,
            display_name=body.display_name,
            actor=Actor.of(principal),
            ctx=ctx,
        )
        return _user_out(user)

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
        response.headers["Cache-Control"] = (
            "no-store"  # everything about the person: never kept by a cache
        )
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
        codes = await q.mfa.regenerate_recovery_codes(session, principal, code=body.code, ctx=ctx)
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
        return sc.ProjectMfaStatusOut(**await q.project_mfa.status(session, principal, client_id))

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
        options, state = await q.passkeys.registration_options(session, principal, passkey=passkey)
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
