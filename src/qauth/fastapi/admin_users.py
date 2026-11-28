# SPDX-License-Identifier: Apache-2.0
"""Routes of admin: users (split out of admin.py, REPO-031)."""

import uuid
from typing import Annotated, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi import Depends, Query, Request, Response

from ..authz import Scope
from ..errors import Forbidden, NotFound
from ..models import (
    INSTANCE_REALM_ID,
    OidcClient,
    ProjectMember,
    Realm,
)
from ..principal import Principal
from . import schemas as sc
from .admin_common import (
    Text,
    _admin_out,
)


def install(d: Any) -> None:
    """Add these routes. `d` carries what the builder has made so far."""
    AuditReaderPlain = d.AuditReaderPlain
    CtxDep = d.CtxDep
    Manager = d.Manager
    ManagerStepUp = d.ManagerStepUp
    ReadSessionDep = d.ReadSessionDep
    SessionDep = d.SessionDep
    actor_of = d.actor_of
    credential_target = d.credential_target
    kit = d.kit
    own_user = d.own_user
    q = d.q
    record_export = d.record_export
    router = d.router
    target_of = d.target_of

    # --- users ---

    @router.get("/users")
    async def list_users(
        manager: Manager,
        session: SessionDep,
        search: Annotated[Text | None, Query(max_length=100)] = None,
        status: Annotated[str | None, Query(pattern="^(active|disabled)$")] = None,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> sc.AdminUserPage:
        rows, total = await q.accounts.list_users(
            session,
            search=search,
            status=status,
            limit=limit,
            offset=offset,
            realm_id=manager.realm_id,
        )
        return sc.AdminUserPage(items=[_admin_out(u) for u in rows], total=total)

    @router.post("/users", status_code=201)
    async def create_user(
        body: sc.AdminUserCreateIn, manager: Manager, session: SessionDep, ctx: CtxDep
    ) -> sc.AdminUserOut:
        if body.is_admin:
            q.stepup.require(manager)  # minting an administrator needs a fresh step-up
            if not manager.is_admin:
                raise Forbidden("cannot_manage_admin")
        user = await q.accounts.create_user(
            session,
            email=body.email,
            password=body.password,
            display_name=body.display_name,
            is_admin=body.is_admin,
            realm_id=manager.realm_id,
            actor=actor_of(manager),
            ctx=ctx,
        )
        return _admin_out(user)

    @router.get("/users/{user_id}")
    async def get_user(
        user_id: uuid.UUID, manager: Manager, session: SessionDep
    ) -> sc.AdminUserOut:
        return _admin_out(await own_user(session, manager, user_id))

    @router.patch("/users/{user_id}")
    async def patch_user(
        user_id: uuid.UUID,
        body: sc.AdminUserPatchIn,
        manager: Manager,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.AdminUserOut:
        user = await target_of(session, manager, user_id)
        if body.is_admin is not None and body.is_admin != user.is_admin:
            if not manager.is_admin:
                raise Forbidden("cannot_manage_admin")
            q.stepup.require(manager)
            await q.accounts.set_admin(
                session, user.id, body.is_admin, actor=actor_of(manager), ctx=ctx
            )
        if body.display_name is not None:
            await q.accounts.update_profile(
                session, user.id, display_name=body.display_name, actor=actor_of(manager), ctx=ctx
            )
        return _admin_out(await q.accounts.get(session, user_id))

    @router.post("/users/{user_id}/disable", status_code=204)
    async def disable_user(
        user_id: uuid.UUID, manager: ManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> Response:
        user = await credential_target(session, manager, user_id)
        await q.accounts.disable_user(session, user.id, actor=actor_of(manager), ctx=ctx)
        return Response(status_code=204)

    @router.post("/users/{user_id}/enable", status_code=204)
    async def enable_user(
        user_id: uuid.UUID, manager: ManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> Response:
        user = await target_of(session, manager, user_id)
        await q.accounts.enable_user(session, user.id, actor=actor_of(manager), ctx=ctx)
        return Response(status_code=204)

    @router.post("/users/{user_id}/force-signout", status_code=204)
    async def force_signout(
        user_id: uuid.UUID,
        manager: ManagerStepUp,
        session: SessionDep,
        ctx: CtxDep,
        include_api_tokens: bool = True,
    ) -> Response:
        """End all of a person's sessions and, by default, revoke their API tokens too (the usual
        reason for a forced sign-out is a compromised account)."""
        user = await credential_target(session, manager, user_id)
        await q.sessions.revoke_user_sessions(
            session, user.id, "forced_by_admin", ctx=ctx, actor=actor_of(manager)
        )
        if include_api_tokens:
            await q.api_tokens.revoke_all_for_user(
                session, user.id, reason="forced_by_admin", actor=actor_of(manager), ctx=ctx
            )
        return Response(status_code=204)

    @router.post("/users/{user_id}/reset-mfa", status_code=204)
    async def reset_mfa(
        user_id: uuid.UUID, manager: ManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> Response:
        user = await credential_target(session, manager, user_id)
        await q.mfa.admin_reset(session, user.id, actor=actor_of(manager), ctx=ctx)
        return Response(status_code=204)

    @router.post("/users/{user_id}/temporary-password")
    async def temporary_password(
        user_id: uuid.UUID, manager: ManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> sc.TempPasswordOut:
        user = await credential_target(session, manager, user_id)
        password = await q.credentials.admin_reset_password(
            session, user.id, actor=actor_of(manager), ctx=ctx
        )
        return sc.TempPasswordOut(temporary_password=password)

    @router.post("/users/{user_id}/impersonate")
    async def impersonate(
        user_id: uuid.UUID,
        body: sc.ImpersonateIn,
        manager: ManagerStepUp,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.ImpersonationOut:
        """Sign in as a user for support. Needs the setting turned on, an instance admin, a fresh
        step-up and a written reason. No refresh token; ends at its time limit."""
        result = await q.impersonation.start(session, manager, user_id, reason=body.reason, ctx=ctx)
        return sc.ImpersonationOut(
            access_token=result.access_token,
            expires_in=result.expires_in,
            session_id=result.session_id,
        )

    @router.get("/users/{user_id}/export")
    async def export_user(
        user_id: uuid.UUID, manager: ManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> sc.UserExportOut:
        user = await credential_target(session, manager, user_id)
        data = await q.privacy.export_user(session, user.id)
        await record_export(session, manager, ctx, "user_data", target_id=str(user.id))
        return sc.UserExportOut(**data)

    @router.delete("/users/{user_id}", status_code=204)
    async def delete_user(
        user_id: uuid.UUID, manager: ManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> Response:
        """Erase an account (its audit trail stays, anonymized)."""
        user = await credential_target(session, manager, user_id)
        await q.privacy.delete_user(session, user.id, actor=actor_of(manager), ctx=ctx)
        return Response(status_code=204)

    @router.post("/users/{user_id}/reset-link")
    async def reset_link(
        user_id: uuid.UUID, manager: ManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> sc.LinkOut:
        """A one-time password reset link to hand over (the reset path when no SMTP is set up)."""
        user = await credential_target(session, manager, user_id)
        link = await q.recovery.admin_reset_link(session, user.id, actor=actor_of(manager), ctx=ctx)
        return sc.LinkOut(link=link)

    @router.post("/users/{user_id}/verify-email", status_code=204)
    async def mark_verified(
        user_id: uuid.UUID, manager: ManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> Response:
        user = await target_of(session, manager, user_id)
        await q.recovery.admin_mark_verified(session, user.id, actor=actor_of(manager), ctx=ctx)
        return Response(status_code=204)

    # --- email settings (permission qauth.settings.manage, step-up for changes) ---

    manage_settings = kit.require("qauth.settings.manage")

    async def settings_with_step_up(
        principal: Annotated[Principal, Depends(manage_settings)],
    ) -> Principal:
        q.stepup.require(principal)
        return principal

    SettingsReader = Annotated[Principal, Depends(manage_settings)]
    SettingsWriter = Annotated[Principal, Depends(settings_with_step_up)]

    async def instance_admin_with_step_up(
        principal: Annotated[Principal, Depends(settings_with_step_up)],
    ) -> Principal:
        """Identity providers decide who can sign in as anyone (SEC-054), so only an instance
        admin may change them, not every holder of settings.manage."""
        if not principal.is_admin:
            raise Forbidden("instance_admin_required")
        return principal

    IdpWriter = Annotated[Principal, Depends(instance_admin_with_step_up)]

    # Inside one project: the same permissions, held *in that project*. An administrator of the
    # project passes for it and for no other; instance administrators pass for every project.
    def project_scope(request: Request) -> Scope:
        return Scope("project", request.path_params["client_id"])

    async def require_group_admin(
        session: AsyncSession, realm: uuid.UUID, principal: Principal
    ) -> None:
        """SEC-171: what applies to every app of a group (its providers, directory keys, policy,
        retention) is for someone who administers every one of those apps, not for the
        administrator of one of them. QAuth's own administrators, who run the instance, are not
        what this guards against (the people-facing routes keep them out with `pool=True`)."""
        if principal.is_admin and principal.realm_id == INSTANCE_REALM_ID:
            return
        found = await session.get(Realm, realm)
        if found is not None and found.kind == "group":
            others = (
                await session.execute(
                    select(OidcClient.client_id)
                    .where(
                        OidcClient.realm_id == realm,
                        OidcClient.client_id.not_in(
                            select(ProjectMember.client_id).where(
                                ProjectMember.user_id == principal.user_id,
                                ProjectMember.is_admin.is_(True),
                            )
                        ),
                    )
                    .limit(1)
                )
            ).first()
            if others is not None:
                raise Forbidden("group_admin_required")

    def in_project(
        permission: str, step_up: bool = False, pool: bool = False, group_wide: bool = False
    ) -> Any:
        """`pool=True` is for what touches the app's people (who they are, invitations, activity):
        only someone from the app's own pool may do it. Instance administrators may set an app
        up but never read its people."""
        check = kit.require(permission, scope=project_scope)

        async def gate(request: Request, principal: Principal, session: SessionDep) -> None:
            realm = await q.realms.of_client(session, request.path_params["client_id"])
            if realm is None:
                raise NotFound("not_found")
            if pool and principal.realm_id != realm:
                raise Forbidden("pool_private")
            if group_wide:
                await require_group_admin(session, realm, principal)

        async def reader(
            request: Request,
            principal: Annotated[Principal, Depends(check)],
            session: SessionDep,
        ) -> Principal:
            await gate(request, principal, session)
            return principal

        async def writer(
            request: Request,
            principal: Annotated[Principal, Depends(check)],
            session: SessionDep,
        ) -> Principal:
            q.stepup.require(principal)
            await gate(request, principal, session)
            return principal

        return Depends(writer if step_up else reader)

    ProjectSettingsReader = Annotated[Principal, in_project("qauth.settings.manage")]
    ProjectSettingsWriter = Annotated[Principal, in_project("qauth.settings.manage", True)]
    ProjectUserReader = Annotated[Principal, in_project("qauth.user.manage", pool=True)]
    ProjectUserWriter = Annotated[Principal, in_project("qauth.user.manage", True, pool=True)]
    ProjectInviter = Annotated[Principal, in_project("qauth.invitation.manage", pool=True)]
    ProjectInviterWriter = Annotated[
        Principal, in_project("qauth.invitation.manage", True, pool=True)
    ]
    ProjectAuditor = Annotated[Principal, in_project("qauth.audit.read", pool=True)]
    # SEC-171: what applies to the whole group (policy, mailer, signing keys)
    ProjectGroupWriter = Annotated[
        Principal, in_project("qauth.settings.manage", True, group_wide=True)
    ]
    # an identity provider decides who may sign in as whom, so only the pool's own administrators
    # set one up: QAuth's administrators could otherwise sign in as anyone in an app's pool
    ProjectSsoReader = Annotated[
        Principal, in_project("qauth.settings.manage", pool=True, group_wide=True)
    ]
    ProjectSsoWriter = Annotated[
        Principal, in_project("qauth.settings.manage", True, pool=True, group_wide=True)
    ]

    @router.get("/email")
    async def get_email_settings(_: SettingsReader, session: SessionDep) -> sc.SmtpSettingsOut:
        return sc.SmtpSettingsOut(**await q.email.public_settings(session))

    @router.put("/email")
    async def put_email_settings(
        body: sc.SmtpSettingsIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SmtpSettingsOut:
        await q.email.configure(
            session,
            host=body.host,
            port=body.port,
            sender=body.sender,
            username=body.username,
            password=body.password,
            security=body.security,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return sc.SmtpSettingsOut(
            **await q.email.public_settings(session)
        )  # API-011: PUT answers the saved state

    @router.post("/email/test", status_code=204)
    async def test_email_settings(
        body: sc.SmtpTestIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.email.send_test(session, body.to, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    @router.delete("/email", status_code=204)
    async def disable_email(admin: IdpWriter, session: SessionDep, ctx: CtxDep) -> Response:
        await q.email.disable(session, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    # --- per-project choices (settings permission, step-up for changes) ---

    # --- reports (permission qauth.audit.read) ---

    @router.get("/reports")
    async def reports(
        _: AuditReaderPlain, session: ReadSessionDep, days: Annotated[int, Query(ge=1, le=90)] = 30
    ) -> dict[str, Any]:
        return await q.reports.overview(session, days)

    @router.get("/reports/export")
    async def reports_export(
        principal: AuditReaderPlain,
        session: SessionDep,
        ctx: CtxDep,
        kind: Annotated[str, Query(max_length=16)],
        days: Annotated[int, Query(ge=1, le=90)] = 30,
    ) -> Response:
        if kind == "people":  # the list of everyone with emails and who is an administrator
            await q.rbac.require(session, principal, "qauth.user.manage")
        q.stepup.require(
            principal
        )  # SEC-147: a bulk export needs a fresh step-up, like a user export
        body = await q.reports.export(session, kind, days)
        await record_export(session, principal, ctx, f"report:{kind}", days=days)
        return Response(
            body,
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="qauth-{kind}.csv"',
                "Cache-Control": "no-store",
            },
        )

    d.IdpWriter = IdpWriter
    d.ProjectAuditor = ProjectAuditor
    d.ProjectInviter = ProjectInviter
    d.ProjectInviterWriter = ProjectInviterWriter
    d.ProjectSettingsReader = ProjectSettingsReader
    d.ProjectSettingsWriter = ProjectSettingsWriter
    d.ProjectGroupWriter = ProjectGroupWriter
    d.require_group_admin = require_group_admin
    d.ProjectSsoReader = ProjectSsoReader
    d.ProjectSsoWriter = ProjectSsoWriter
    d.ProjectUserReader = ProjectUserReader
    d.ProjectUserWriter = ProjectUserWriter
    d.SettingsReader = SettingsReader
    d.SettingsWriter = SettingsWriter
    d.manage_settings = manage_settings
