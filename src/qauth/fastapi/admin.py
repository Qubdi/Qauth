# SPDX-License-Identifier: Apache-2.0
"""Admin and audit endpoints. Like kit.py, this file must not use postponed annotations."""

import uuid
from collections.abc import Sequence
from typing import Annotated, Any

from pydantic import AfterValidator
from sqlalchemy import select

from fastapi import APIRouter, Depends, Query, Request, Response

from ..audit import CATEGORIES, Actor, AuditCsv, Events
from ..authz import APP_ADMIN_ROLE, Scope
from ..config import RequestContext
from ..errors import AuthError, Conflict, Forbidden, NotFound
from ..models import (
    INSTANCE_REALM_ID,
    AuditLog,
    Invitation,
    OidcClient,
    ProjectMember,
    Realm,
    User,
)
from ..principal import Principal
from . import schemas as sc

MAX_EXPORT_ROWS = 10_000
PROJECT_INVITE_MAX_USES = 50  # a project invitation makes accounts on the whole instance


def _is_project_invitation(i: Invitation, client_id: str) -> bool:
    """Only invitations made for this project, not instance ones that merely carry its tag."""
    return i.project == client_id and i.scope_type == "project" and i.scope_id == client_id


def _no_nul(value: str) -> str:
    if "\x00" in value:
        raise ValueError("NUL characters are not allowed")
    return value


Text = Annotated[str, AfterValidator(_no_nul)]


def _admin_out(u: User) -> sc.AdminUserOut:
    return sc.AdminUserOut(
        id=u.id,
        email=u.email,
        display_name=u.display_name,
        status=u.status,
        is_admin=u.is_admin,
        mfa_enabled=u.mfa_enabled,
        must_change_password=u.must_change_password,
        email_verified=u.email_verified,
        created_at=u.created_at,
        last_login_at=u.last_login_at,
    )


def _audit_out(r: AuditLog) -> sc.AuditRowOut:
    return sc.AuditRowOut(
        id=r.id,
        occurred_at=r.occurred_at,
        event=r.event,
        outcome=r.outcome,
        product=r.product,
        scope_type=r.scope_type,
        scope_id=r.scope_id,
        actor_type=r.actor_type,
        actor_id=r.actor_id,
        actor_email=r.actor_email,
        target_type=r.target_type,
        target_id=r.target_id,
        ip=r.ip,
        user_agent=r.user_agent,
        request_id=r.request_id,
        details=r.details,
    )


def build_admin_router(kit: Any) -> tuple[APIRouter, APIRouter]:
    """Returns the `/admin` router and the `/me` router."""
    q = kit.q
    SessionDep, CtxDep, UserSession = kit.SessionDep, kit.CtxDep, kit.UserSession
    ReadSessionDep = kit.ReadSessionDep  # a read replica, when there is one: only for routes that just read

    # signed in is the floor for every admin route, so a route added without its own permission
    # guard is still closed to strangers (each route adds the permission it needs)
    router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(kit._current)])
    Manager = Annotated[Principal, Depends(kit.require("qauth.user.manage"))]
    manage = kit.require("qauth.user.manage")

    async def manager_with_step_up(principal: Annotated[Principal, Depends(manage)]) -> Principal:
        """Permission first (so strangers learn nothing), then a fresh step-up."""
        q.stepup.require(principal)
        return principal

    ManagerStepUp = Annotated[Principal, Depends(manager_with_step_up)]
    RoleManager = Annotated[Principal, Depends(kit.require("qauth.role.manage"))]
    role_manage = kit.require("qauth.role.manage")

    async def role_manager_with_step_up(
        principal: Annotated[Principal, Depends(role_manage)],
    ) -> Principal:
        """Every change to who holds which permission, or what a role gives, needs a fresh step-up."""
        q.stepup.require(principal)
        return principal

    RoleManagerStepUp = Annotated[Principal, Depends(role_manager_with_step_up)]
    AuditReaderPlain = Annotated[Principal, Depends(kit.require("qauth.audit.read"))]

    def actor_of(p: Principal) -> Actor:
        return Actor.of(p)

    async def own_user(session: Any, manager: Principal, user_id: uuid.UUID) -> User:
        """A person of the manager's own pool. Anyone from another pool is "not found": QAuth's
        administrators cannot see, or act on, the people of the apps."""
        user = await q.accounts.get(session, user_id)
        if user.realm_id != manager.realm_id:
            raise NotFound("user_not_found")
        return user

    async def target_of(session: Any, manager: Principal, user_id: uuid.UUID) -> User:
        """The user an admin action is about. Only instance admins may act on instance admins,
        and nobody may use these endpoints on themselves (use the account pages instead)."""
        user = await own_user(session, manager, user_id)
        if user.id == manager.user_id:
            raise Conflict("cannot_modify_self")
        if user.is_admin and not manager.is_admin:
            raise Forbidden("cannot_manage_admin")
        return user

    async def member_target(
        session: Any, manager: Principal, client_id: str, user_id: uuid.UUID
    ) -> User:
        """The person a project member action is about: like `target_of`, plus nobody may act on
        someone who administers the project unless they do too, so a user manager cannot strip the
        administrators of the project or itself."""
        user = await target_of(session, manager, user_id)
        if not manager.is_admin:
            scope = Scope("project", client_id)
            member = await session.get(ProjectMember, (user.id, client_id))
            if (
                member is not None
                and member.is_admin
                and not await q.rbac.may_grant(session, manager, APP_ADMIN_ROLE, scope)
            ):
                raise Forbidden("cannot_manage_admin")
        return user

    async def credential_target(session: Any, manager: Principal, user_id: uuid.UUID) -> User:
        """Like `target_of`, for actions that take over a login (reset a password or MFA, hand out a
        reset link): a non-admin user manager may not do it to anyone whose roles hold more than
        the manager does, or the weaker account could be used to become the stronger one."""
        user = await target_of(session, manager, user_id)
        if not manager.is_admin:
            for a in await q.rbac.list_assignments(session, user_id=user.id):
                scope = Scope(a.scope_type, a.scope_id)
                if not await q.rbac.may_grant(session, manager, a.role, scope):
                    raise Forbidden("cannot_manage_admin")
            flagged = await session.execute(
                select(ProjectMember.client_id).where(
                    ProjectMember.user_id == user.id, ProjectMember.is_admin.is_(True)
                )
            )
            for (client_id,) in flagged.all():
                if not await q.rbac.may_grant(
                    session, manager, APP_ADMIN_ROLE, Scope("project", client_id)
                ):
                    raise Forbidden("cannot_manage_admin")
        return user

    async def record_export(
        session: Any,
        principal: Principal,
        ctx: RequestContext,
        kind: str,
        *,
        target_id: str | None = None,
        **details: Any,
    ) -> None:
        """Every export of people's data leaves a row saying who took what."""
        q.audit.write(
            session,
            Events.DATA_EXPORTED,
            actor=actor_of(principal),
            ctx=ctx,
            target_type="user" if target_id else "",
            target_id=target_id or "",
            details={"kind": kind, **details},
        )
        await session.commit()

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
        user_id: uuid.UUID, manager: Manager, session: SessionDep, ctx: CtxDep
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
                # SEC-171: what applies to every app of a group (its providers, directory keys,
                # policy, retention) is for someone who administers every one of those apps, not
                # for the administrator of one of them
                found = await session.get(Realm, realm)
                if found is not None and found.kind == "group":
                    others = (
                        await session.execute(
                            select(OidcClient.client_id).where(
                                OidcClient.realm_id == realm,
                                OidcClient.client_id.not_in(
                                    select(ProjectMember.client_id).where(
                                        ProjectMember.user_id == principal.user_id,
                                        ProjectMember.is_admin.is_(True),
                                    )
                                ),
                            ).limit(1)
                        )
                    ).first()
                    if others is not None:
                        raise Forbidden("group_admin_required")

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
    # an identity provider decides who may sign in as whom, so only the pool's own administrators
    # set one up: QAuth's administrators could otherwise sign in as anyone in an app's pool
    ProjectSsoReader = Annotated[Principal, in_project("qauth.settings.manage", pool=True, group_wide=True)]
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
        return sc.SmtpSettingsOut(**await q.email.public_settings(session))  # API-011: PUT answers the saved state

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
        q.stepup.require(principal)  # SEC-147: a bulk export needs a fresh step-up, like a user export
        body = await q.reports.export(session, kind, days)
        await record_export(session, principal, ctx, f"report:{kind}", days=days)
        return Response(
            body,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="qauth-{kind}.csv"', "Cache-Control": "no-store"},
        )

    # --- who may sign up (settings permission, step-up for changes) ---

    @router.get("/signup")
    async def get_signup(_: SettingsReader, session: SessionDep) -> sc.SignupSettingsOut:
        return sc.SignupSettingsOut(**await q.signup.settings(session))

    @router.put("/signup")
    async def put_signup(
        body: sc.SignupIO, admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SignupSettingsOut:
        return sc.SignupSettingsOut(**await q.signup.update(
            session,
            mode=body.mode,
            domains=body.domains,
            require_verified=body.require_verified,
            actor=actor_of(admin),
            ctx=ctx,
            )
        )

    async def pool_signup_out(session: Any, client_id: str) -> sc.PoolSignupOut:
        realm = await realm_of_app(session, client_id)
        return sc.PoolSignupOut(
            **await q.signup.pool_settings(session, realm),
            email_ready=await q.email.enabled(session, project=client_id),
        )

    @router.get("/projects/{client_id}/signup")
    async def get_project_signup(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> sc.PoolSignupOut:
        return await pool_signup_out(session, client_id)

    @router.put("/projects/{client_id}/signup")
    async def put_project_signup(
        client_id: str,
        body: sc.PoolSignupIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.PoolSignupOut:
        """Let people join this app's pool (its group's, if it is in one) without an invitation:
        anyone, or only those with an email address from the listed domains. They can do nothing
        until they have verified the address, so it needs working email."""
        await q.signup.update_pool(
            session,
            await realm_of_app(session, client_id),
            client_id,
            mode=body.mode,
            domains=body.domains,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return await pool_signup_out(session, client_id)

    @router.put("/projects/{client_id}/origins")
    async def put_origins(
        client_id: str,
        body: sc.OriginsIO,
        admin: ProjectSettingsWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.OriginsIO:
        """The websites whose pages may call this API from a browser for this app (CORS): exact
        origins such as `https://app.example.com`. Replaces the list."""
        origins = await q.projects.set_origins(
            session, client_id, body.origins, actor=actor_of(admin), ctx=ctx
        )
        return sc.OriginsIO(origins=origins)

    @router.put("/projects/{client_id}/mail-links")
    async def put_mail_links(
        client_id: str,
        body: sc.MailLinksIO,
        admin: ProjectSettingsWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.MailLinksIO:
        """Where the links in this app's mail lead (verification, password reset, invitation, email
        change): into the app's own screens, on an address it registered. Replaces the set."""
        links = await q.projects.set_mail_links(
            session, client_id, body.model_dump(), actor=actor_of(admin), ctx=ctx
        )
        return sc.MailLinksIO(**links)

    @router.get("/projects/{client_id}/domains")
    async def project_domains(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> list[sc.DomainOut]:
        """The email domains this app's pool lists (for sign-up and for providers), each with
        whether its ownership is proved and the DNS record to publish. A domain rule counts only
        for verified domains."""
        realm = await realm_of_app(session, client_id)
        return [sc.DomainOut(**d) for d in await q.domains.status(session, realm)]

    @router.post("/projects/{client_id}/domains/{domain}/verify")
    async def verify_project_domain(
        client_id: str, domain: str, admin: ProjectSsoWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.DomainOut:
        """Look for the DNS record now. `409 domain_not_verified` if it is not there (yet)."""
        realm = await realm_of_app(session, client_id)
        return sc.DomainOut(
            **await q.domains.verify(session, realm, domain, actor=actor_of(admin), ctx=ctx)
        )

    @router.get("/app-defaults")
    async def get_app_defaults(_: SettingsReader, session: SessionDep) -> sc.AppDefaultsIO:
        return sc.AppDefaultsIO(**await q.projects.defaults(session))

    @router.put("/app-defaults")
    async def put_app_defaults(
        body: sc.AppDefaultsIO, admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.AppDefaultsIO:
        return sc.AppDefaultsIO(
            **await q.projects.set_defaults(session, mfa=body.mfa, actor=actor_of(admin), ctx=ctx)
        )

    @router.get("/projects/{client_id}")
    async def get_project(
        client_id: str, _: ProjectSettingsReader, session: SessionDep
    ) -> sc.ProjectViewOut:
        return sc.ProjectViewOut(**await q.projects.view(session, client_id))

    @router.patch("/projects/{client_id}")
    async def patch_project(
        client_id: str,
        body: sc.ProjectPolicyIn,
        admin: ProjectSettingsWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.ProjectViewOut:
        return sc.ProjectViewOut(**await q.projects.update(
            session,
            client_id,
            access=body.access,
            mfa=body.mfa,
            sso_mode=body.sso.mode if body.sso else None,
            sso_providers=body.sso.providers if body.sso else None,
            email=body.email,
            password=body.password.model_dump() if body.password else None,
            extra_mfa=body.extra_mfa,
            extra_members_only=body.extra_members_only,
            actor=actor_of(admin),
            ctx=ctx,
        ))

    # --- break-glass: the only two things QAuth's administrators may do for an app's people ---
    # They cannot list or read those people. They can start a pool (invite its first administrator)
    # and reset a password the person has lost. Both need a fresh step-up and are audited.

    async def pool_administrators(session: Any, realm: uuid.UUID) -> set[uuid.UUID]:
        """The active people of this pool who administer one of its apps."""
        found = await session.execute(
            select(ProjectMember.user_id)
            .join(User, User.id == ProjectMember.user_id)
            .where(
                User.realm_id == realm,
                User.status == "active",
                ProjectMember.is_admin.is_(True),
            )
        )
        return set(found.scalars())

    @router.post("/projects/{client_id}/first-admin", status_code=201)
    async def invite_first_admin(
        client_id: str, body: sc.FirstAdminIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.ProjectInvitationOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        # SEC-142: a break-glass for a pool nobody runs. Once it has an active administrator, the
        # pool's own administrators add the next one (members/administrator).
        if await pool_administrators(session, realm):
            raise Conflict("pool_has_administrator")
        inv, token = await q.invitations.create(
            session,
            project_admin=True,
            scope_type="project",
            scope_id=client_id,
            email=body.email,
            ttl_days=body.ttl_days,
            max_uses=1,
            project=client_id,
            send_email=body.send_email,
            actor=actor_of(admin),
            ctx=ctx,
        )
        q.audit.write(
            session,
            Events.REALM_FIRST_ADMIN,
            actor=actor_of(admin),
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"invitation_id": str(inv.id)},
        )
        await session.commit()
        return sc.ProjectInvitationOut(
            id=str(inv.id),
            token=None if inv.emailed else token,
            email=inv.email,
            administrator=True,
        )

    @router.post("/projects/{client_id}/reset-password")
    async def reset_pool_password(
        client_id: str,
        body: sc.PoolPasswordResetIn,
        admin: IdpWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.TempPasswordOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        user = await q.accounts.get_by_email(session, body.email, realm)
        if user is None:
            raise NotFound("user_not_found")
        # SEC-142: the break-glass is for a pool's administrator who is locked out (or a pool with
        # none). In a pool that has administrators, anyone else's lost password is theirs to reset.
        admins = await pool_administrators(session, realm)
        if admins and user.id not in admins:
            raise Conflict("pool_has_administrator")
        password = await q.credentials.admin_reset_password(
            session, user.id, actor=actor_of(admin), ctx=ctx
        )
        q.audit.write(
            session,
            Events.REALM_PASSWORD_RESET,
            actor=actor_of(admin),
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"user_id": str(user.id)},
        )
        await session.commit()
        return sc.TempPasswordOut(temporary_password=password)

    # --- who belongs to a project (user management permission; changes need a fresh step-up) ---

    @router.get("/projects/{client_id}/members")
    async def project_members(
        client_id: str,
        _: ProjectUserReader,
        session: SessionDep,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 500,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[sc.MemberOut]:
        found = await q.projects.members(session, client_id, limit=limit, offset=offset)
        return [sc.MemberOut(**m) for m in found]

    @router.post("/projects/{client_id}/members", status_code=201)
    async def add_project_member(
        client_id: str,
        body: sc.MemberIn,
        admin: ProjectUserWriter,
        session: SessionDep,
        ctx: CtxDep,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 500,  # SRV-068: the page of members returned
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[sc.MemberOut]:
        # The answer is the same whether or not the email belongs to an account (no way to probe
        # which addresses exist); the caller sees who is in the project in the list it gets back.
        user = await q.accounts.get_by_email(
            session, body.email, await q.realms.of_client(session, client_id) or admin.realm_id
        )
        if user is not None:
            await q.projects.add_member(
                session,
                client_id,
                user.id,
                administrator=body.administrator,
                granter=admin,
                actor=actor_of(admin),
                ctx=ctx,
            )
        return [
            sc.MemberOut(**m)
            for m in await q.projects.members(session, client_id, limit=limit, offset=offset)
        ]

    @router.put("/projects/{client_id}/members/{user_id}/administrator")
    async def set_project_administrator(
        client_id: str,
        user_id: uuid.UUID,
        body: sc.AdministratorIn,
        admin: ProjectUserWriter,
        session: SessionDep,
        ctx: CtxDep,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 500,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[sc.MemberOut]:
        """Make a member an administrator of the app, or take that away."""
        await member_target(session, admin, client_id, user_id)
        if not await q.projects.is_member(session, user_id, client_id):
            raise NotFound("user_not_found")
        await q.projects.add_member(
            session,
            client_id,
            user_id,
            administrator=body.administrator,
            granter=admin,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return [
            sc.MemberOut(**m)
            for m in await q.projects.members(session, client_id, limit=limit, offset=offset)
        ]

    @router.delete("/projects/{client_id}/members/{user_id}", status_code=204)
    async def remove_project_member(
        client_id: str,
        user_id: uuid.UUID,
        admin: ProjectUserWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> Response:
        await member_target(session, admin, client_id, user_id)
        await q.projects.remove_member(session, client_id, user_id, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    @router.delete("/projects/{client_id}/members/{user_id}/mfa", status_code=204)
    async def reset_project_member_mfa(
        client_id: str,
        user_id: uuid.UUID,
        admin: ProjectUserWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> Response:
        await member_target(session, admin, client_id, user_id)
        await q.project_mfa.reset(session, client_id, user_id, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    @router.get("/users/{user_id}/projects")
    async def user_projects(
        user_id: uuid.UUID, manager: Manager, session: SessionDep
    ) -> list[sc.UserProjectOut]:
        await own_user(session, manager, user_id)
        return [sc.UserProjectOut(**p) for p in await q.projects.projects_of(session, user_id)]

    @router.put("/projects/{client_id}/email", status_code=204)
    async def put_project_email(
        client_id: str,
        body: sc.SmtpSettingsIn,
        admin: ProjectSettingsWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> Response:
        if not await q.projects.exists(session, client_id):
            raise NotFound("not_found")
        await q.email.configure(
            session,
            host=body.host,
            port=body.port,
            sender=body.sender,
            username=body.username,
            password=body.password,
            security=body.security,
            key=await q.projects.email_key(session, client_id),
            actor=actor_of(admin),
            ctx=ctx,
        )
        return Response(status_code=204)

    @router.post("/projects/{client_id}/email/test", status_code=204)
    async def test_project_email(
        client_id: str,
        body: sc.SmtpTestIn,
        admin: ProjectSettingsWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> Response:
        if not await q.projects.exists(session, client_id):
            raise NotFound("not_found")
        await q.email.send_test(
            session,
            body.to,
            key=await q.projects.email_key(session, client_id),
            actor=actor_of(admin),
            ctx=ctx,
        )
        return Response(status_code=204)

    # --- one project's invitations, activity and reports (permissions held in that project) ---

    @router.get("/projects/{client_id}/invitations")
    async def project_invitations(
        client_id: str,
        _: ProjectInviter,
        session: SessionDep,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 1000,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[sc.InvitationOut]:
        rows = [
            i
            for i in await q.invitations.list(
                session, active_only=False, project=client_id, limit=limit, offset=offset
            )
            if _is_project_invitation(i, client_id)  # (also filtered in SQL; belt and braces)
        ]
        return [
            sc.InvitationOut(
                id=i.id,
                email=i.email,
                role=i.role,
                scope_type=i.scope_type,
                scope_id=i.scope_id,
                make_admin=i.make_admin,
                administrator=i.project_admin,
                project=i.project,
                expires_at=i.expires_at,
                max_uses=i.max_uses,
                uses=i.uses,
                revoked=i.revoked_at is not None,
            )
            for i in rows
        ]

    @router.post("/projects/{client_id}/invitations", status_code=201)
    async def create_project_invitation(
        client_id: str,
        body: sc.ProjectInvitationIn,
        principal: ProjectInviterWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.ProjectInvitationOut:
        if not await q.projects.exists(session, client_id):
            raise NotFound("not_found")
        scope = Scope("project", client_id)
        if body.max_uses > PROJECT_INVITE_MAX_USES:
            raise AuthError("invalid_max_uses", status=422)
        if body.administrator and (body.max_uses != 1 or not body.email):
            # an administrator's link is for one named person, never a shared multi-use link
            raise AuthError("administrator_invite_needs_email_and_single_use", status=422)
        if body.administrator and not await q.rbac.may_grant(
            session, principal, APP_ADMIN_ROLE, scope
        ):
            raise Forbidden("cannot_grant_more_than_you_hold")
        inv, token = await q.invitations.create(
            session,
            project_admin=body.administrator,
            scope_type="project",
            scope_id=client_id,
            email=body.email,
            ttl_days=body.ttl_days,
            max_uses=body.max_uses,
            project=client_id,
            send_email=body.send_email,
            actor=actor_of(principal),
            ctx=ctx,
        )
        return sc.ProjectInvitationOut(
            id=str(inv.id),
            token=None if inv.emailed else token,
            email=inv.email,
            administrator=inv.project_admin,
        )

    @router.post("/projects/{client_id}/invitations/bulk", status_code=201)
    async def create_project_invitations_bulk(
        client_id: str,
        body: sc.BulkInvitationIn,
        principal: ProjectInviterWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.BulkInvitationOut:
        """Invite many people to this app at once (single-use links bound to their addresses).
        Never makes administrators; an app keeps its own roles."""
        if not await q.projects.exists(session, client_id):
            raise NotFound("not_found")
        if body.role or body.scope_type != "instance":
            raise AuthError("invalid_invitation_scope", status=422)
        results = await q.invitations.create_many(
            session,
            sc.bulk_addresses(body),
            scope_type="project",
            scope_id=client_id,
            ttl_days=body.ttl_days if body.ttl_days is not None else 7,
            send_email=body.send_email,
            project=client_id,
            actor=actor_of(principal),
            ctx=ctx,
        )
        return sc.bulk_out(results)

    @router.delete("/projects/{client_id}/invitations/{invitation_id}", status_code=204)
    async def revoke_project_invitation(
        client_id: str,
        invitation_id: uuid.UUID,
        principal: ProjectInviterWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> Response:
        mine = {
            i.id
            for i in await q.invitations.list(
                session, project=client_id, invitation_id=invitation_id
            )
            if _is_project_invitation(i, client_id)
        }
        if invitation_id not in mine:
            raise NotFound("not_found")
        await q.invitations.revoke(session, invitation_id, actor=actor_of(principal), ctx=ctx)
        return Response(status_code=204)

    @router.get("/projects/{client_id}/reports")
    async def project_reports(
        client_id: str,
        _: ProjectAuditor,
        session: ReadSessionDep,
        days: Annotated[int, Query(ge=1, le=90)] = 30,
    ) -> dict[str, Any]:
        return await q.reports.project(session, client_id, days)

    _CATEGORY = "^(" + "|".join(CATEGORIES) + ")$"

    async def project_audit_rows(
        session: Any,
        client_id: str,
        *,
        event: str | None,
        outcome: str | None,
        category: str | None,
        before_id: int | None,
        limit: int,
    ) -> list[AuditLog]:
        return await fetch_audit(
            session,
            project=client_id,
            realm_id=await q.realms.of_client(session, client_id),
            event=event,
            events=CATEGORIES[category] if category else None,
            outcome=outcome,
            before_id=before_id,
            limit=limit,
        )

    @router.get("/projects/{client_id}/audit")
    async def project_audit(
        client_id: str,
        _: ProjectAuditor,
        session: ReadSessionDep,
        event: Annotated[Text | None, Query(max_length=64)] = None,
        outcome: Annotated[str | None, Query(pattern="^(success|failure)$")] = None,
        category: Annotated[str | None, Query(pattern=_CATEGORY)] = None,
        before_id: Annotated[int | None, Query(ge=1)] = None,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 50,
    ) -> sc.AuditPage:
        rows = await project_audit_rows(
            session,
            client_id,
            event=event,
            outcome=outcome,
            category=category,
            before_id=before_id,
            limit=limit,
        )
        return sc.AuditPage(
            items=[_audit_out(r) for r in rows],
            next_before_id=rows[-1].id if len(rows) == limit else None,
        )

    @router.get("/projects/{client_id}/audit/export")
    async def export_project_audit(
        client_id: str,
        principal: ProjectAuditor,
        session: SessionDep,
        ctx: CtxDep,
        event: Annotated[Text | None, Query(max_length=64)] = None,
        outcome: Annotated[str | None, Query(pattern="^(success|failure)$")] = None,
        category: Annotated[str | None, Query(pattern=_CATEGORY)] = None,
    ) -> Response:
        q.stepup.require(principal)  # SEC-147
        built = AuditCsv()  # SRV-070: rendered page by page; the rows are not all kept
        before: int | None = None
        while built.rows < MAX_EXPORT_ROWS:
            rows = await project_audit_rows(
                session,
                client_id,
                event=event,
                outcome=outcome,
                category=category,
                before_id=before,
                limit=200,
            )
            built.add(rows, room=MAX_EXPORT_ROWS - built.rows)
            if len(rows) < 200:
                break
            before = rows[-1].id
        await record_export(
            session, principal, ctx, "audit", format="csv", rows=built.rows, project=client_id
        )
        return Response(
            built.text(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="activity.csv"', "Cache-Control": "no-store"},
        )

    # --- signing keys: QAuth's own, and one pool's (an app's or a group's) ---

    @router.get("/keys")
    async def get_keys(_: SettingsReader, session: SessionDep) -> sc.KeysOut:
        return sc.KeysOut(**await q.key_rotation.status(session, INSTANCE_REALM_ID))

    @router.put("/keys/schedule")
    async def put_keys_schedule(
        body: sc.KeyScheduleIn, admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.KeysOut:
        await q.key_rotation.set_schedule(
            session, INSTANCE_REALM_ID, body.rotate_every_days, actor=actor_of(admin), ctx=ctx
        )
        return sc.KeysOut(**await q.key_rotation.status(session, INSTANCE_REALM_ID))

    @router.post("/keys/rotate", status_code=204)
    async def rotate_keys(admin: SettingsWriter, session: SessionDep, ctx: CtxDep) -> Response:
        await q.key_rotation.rotate(session, INSTANCE_REALM_ID, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    @router.get("/projects/{client_id}/keys")
    async def get_project_keys(
        client_id: str, _: ProjectSettingsReader, session: SessionDep
    ) -> sc.KeysOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return sc.KeysOut(**await q.key_rotation.status(session, realm))

    @router.put("/projects/{client_id}/keys/schedule")
    async def put_project_keys_schedule(
        client_id: str,
        body: sc.KeyScheduleIn,
        admin: ProjectSettingsWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.KeysOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        await q.key_rotation.set_schedule(
            session, realm, body.rotate_every_days, actor=actor_of(admin), ctx=ctx
        )
        return sc.KeysOut(**await q.key_rotation.status(session, realm))

    @router.post("/projects/{client_id}/keys/rotate", status_code=204)
    async def rotate_project_keys(
        client_id: str, admin: ProjectSettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        await q.key_rotation.rotate(session, realm, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    # --- audit webhook (settings permission, step-up for changes) ---

    @router.get("/audit-webhook")
    async def get_audit_webhook(_: SettingsReader, session: SessionDep) -> sc.WebhookOut:
        return sc.WebhookOut(**await q.sinks.webhook_settings(session))

    @router.put("/audit-webhook")
    async def put_audit_webhook(
        body: sc.WebhookIn, admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.WebhookOut:
        await q.sinks.configure_webhook(
            session,
            url=body.url,
            secret=body.secret,
            enabled=body.enabled,
            replay_history=body.replay_history,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return sc.WebhookOut(**await q.sinks.webhook_settings(session))

    @router.post("/audit-webhook/test", status_code=204)
    async def test_audit_webhook(
        admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.sinks.test_webhook(session, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    @router.delete("/audit-webhook", status_code=204)
    async def delete_audit_webhook(
        admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.sinks.remove_webhook(session, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    # --- products allowed to sign in through this instance (OIDC provider mode) ---

    def client_out(c: Any, secret: str | None = None) -> sc.OidcClientOut:
        return sc.OidcClientOut(
            client_id=c.client_id,
            name=c.name,
            redirect_uris=c.redirect_uris,
            scopes=c.scopes,
            public=c.secret_hash is None,
            enabled=c.enabled,
            backchannel_logout_uri=c.backchannel_logout_uri,
            post_logout_redirect_uris=list(c.post_logout_redirect_uris or []),
            lifecycle_uri=c.lifecycle_uri,
            realm_id=c.realm_id,
            client_secret=secret,
        )

    @router.get("/oidc-clients")
    async def list_oidc_clients(_: SettingsReader, session: SessionDep) -> list[sc.OidcClientOut]:
        return [client_out(c) for c in await q.oidc.list_clients(session)]

    @router.post("/oidc-clients", status_code=201)
    async def create_oidc_client(
        body: sc.OidcClientIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.OidcClientOut:
        client, secret = await q.oidc.create_client(
            session,
            name=body.name,
            redirect_uris=body.redirect_uris,
            scopes=body.scopes,
            public=body.public,
            backchannel_logout_uri=body.backchannel_logout_uri,
            post_logout_redirect_uris=body.post_logout_redirect_uris,
            lifecycle_uri=body.lifecycle_uri,
            realm_id=body.realm_id,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return client_out(client, secret)

    @router.patch("/oidc-clients/{client_id}")
    async def update_oidc_client(
        client_id: str,
        body: sc.OidcClientPatchIn,
        admin: IdpWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.OidcClientOut:
        client, secret = await q.oidc.update_client(
            session,
            client_id,
            redirect_uris=body.redirect_uris,
            enabled=body.enabled,
            rotate_secret=body.rotate_secret,
            lifecycle_uri=body.lifecycle_uri,
            post_logout_redirect_uris=body.post_logout_redirect_uris,
            scopes=body.scopes,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return client_out(client, secret)

    @router.delete("/oidc-clients/{client_id}", status_code=204)
    async def delete_oidc_client(
        client_id: str, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.oidc.delete_client(session, client_id, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    # --- pools of people: groups and standalone apps (instance administrators only) ---

    async def instance_admin_reader(
        principal: Annotated[Principal, Depends(manage_settings)],
    ) -> Principal:
        if not principal.is_admin:
            raise Forbidden("instance_admin_required")
        return principal

    InstanceAdminReader = Annotated[Principal, Depends(instance_admin_reader)]

    # QAuth's own password rules: the server settings until an administrator saves others here

    async def instance_rules_out(session: Any) -> sc.InstancePasswordRulesOut:
        return sc.InstancePasswordRulesOut(
            rules=sc.PasswordRulesOut(**(await q.realms.instance_rules(session)).as_dict()),
            defaults=sc.PasswordRulesOut(**q.realms.env_rules().as_dict()),
            customised=await q.realms.instance_rules_customised(session),
        )

    @router.get("/password-rules")
    async def get_password_rules(
        _: SettingsReader, session: SessionDep
    ) -> sc.InstancePasswordRulesOut:
        return await instance_rules_out(session)

    @router.put("/password-rules")
    async def put_password_rules(
        body: sc.PasswordChoiceIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.InstancePasswordRulesOut:
        await q.realms.set_instance_rules(
            session, body.model_dump(), actor=actor_of(admin), ctx=ctx
        )
        return await instance_rules_out(session)

    @router.delete("/password-rules")
    async def reset_password_rules(
        admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.InstancePasswordRulesOut:
        await q.realms.reset_instance_rules(session, actor=actor_of(admin), ctx=ctx)
        return await instance_rules_out(session)

    @router.get("/realms")
    async def list_realms(_: InstanceAdminReader, session: SessionDep) -> list[sc.RealmOut]:
        return [sc.RealmOut(**r) for r in await q.realms.list(session)]

    @router.post("/realms", status_code=201)
    async def create_realm(
        body: sc.RealmIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.RealmOut:
        realm = await q.realms.create_group(
            session, body.name, actor=actor_of(admin), ctx=ctx
        )
        return sc.RealmOut(**await q.realms.describe(session, realm.id))

    @router.patch("/realms/{realm_id}")
    async def rename_realm(
        realm_id: uuid.UUID, body: sc.RealmIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.RealmOut:
        await q.realms.rename(session, realm_id, body.name, actor=actor_of(admin), ctx=ctx)
        return sc.RealmOut(**await q.realms.describe(session, realm_id))

    @router.delete("/realms/{realm_id}", status_code=204)
    async def delete_realm(
        realm_id: uuid.UUID, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.realms.delete_group(session, realm_id, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    @router.put("/projects/{client_id}/realm")
    async def move_project(
        client_id: str, body: sc.RealmMoveIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.ProjectViewOut:
        await q.realms.move_client(
            session, client_id, body.realm_id, actor=actor_of(admin), ctx=ctx
        )
        return sc.ProjectViewOut(**await q.projects.view(session, client_id))

    # --- risk-based sign-in: what a sign-in from a new device or country leads to ---

    @router.get("/risk")
    async def get_risk(_: SettingsReader, session: SessionDep) -> sc.RiskOut:
        return sc.RiskOut(**await q.risk.policy(session, INSTANCE_REALM_ID))

    @router.put("/risk")
    async def put_risk(
        body: sc.RiskIn, admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.RiskOut:
        return sc.RiskOut(
            **await q.risk.set_policy(
                session, INSTANCE_REALM_ID, body.mode, actor=actor_of(admin), ctx=ctx
            )
        )

    # an app's or group's own people: their own administrators choose
    @router.get("/projects/{client_id}/risk")
    async def get_project_risk(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> sc.RiskOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return sc.RiskOut(**await q.risk.policy(session, realm))

    @router.put("/projects/{client_id}/risk")
    async def put_project_risk(
        client_id: str,
        body: sc.RiskIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.RiskOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return sc.RiskOut(
            **await q.risk.set_policy(session, realm, body.mode, actor=actor_of(admin), ctx=ctx)
        )

    # --- SCIM: a key for a company directory to keep one pool of people in step ---

    def scim_out(row: Any, token: str | None = None) -> sc.ScimTokenOut:
        base = (q.config.public_url or "").rstrip("/") + "/auth/scim/v2"
        return sc.ScimTokenOut(
            id=str(row.id),
            name=row.name,
            created_at=row.created_at,
            last_used_at=row.last_used_at,
            token=token,
            base_url=base if token else None,
        )

    @router.get("/scim-tokens")
    async def list_scim_tokens(_: InstanceAdminReader, session: SessionDep) -> list[sc.ScimTokenOut]:
        return [scim_out(r) for r in await q.scim.tokens(session, INSTANCE_REALM_ID)]

    @router.post("/scim-tokens", status_code=201)
    async def create_scim_token(
        body: sc.ScimTokenIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.ScimTokenOut:
        row, token = await q.scim.create_token(
            session, INSTANCE_REALM_ID, body.name, actor=actor_of(admin), ctx=ctx
        )
        return scim_out(row, token)

    @router.delete("/scim-tokens/{token_id}", status_code=204)
    async def revoke_scim_token(
        token_id: uuid.UUID, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.scim.revoke_token(session, INSTANCE_REALM_ID, token_id, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    # an app's pool (its group's, if it is in one): only the pool's own administrators, like its
    # identity provider, because the directory decides who has an account there
    @router.get("/projects/{client_id}/scim-tokens")
    async def list_project_scim_tokens(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> list[sc.ScimTokenOut]:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return [scim_out(r) for r in await q.scim.tokens(session, realm)]

    @router.post("/projects/{client_id}/scim-tokens", status_code=201)
    async def create_project_scim_token(
        client_id: str,
        body: sc.ScimTokenIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.ScimTokenOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        row, token = await q.scim.create_token(
            session, realm, body.name, actor=actor_of(admin), ctx=ctx
        )
        return scim_out(row, token)

    @router.delete("/projects/{client_id}/scim-tokens/{token_id}", status_code=204)
    async def revoke_project_scim_token(
        client_id: str,
        token_id: uuid.UUID,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> Response:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        await q.scim.revoke_token(session, realm, token_id, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    # --- single sign-on providers (settings permission, step-up for changes) ---

    def provider_out(p: Any) -> sc.SsoProviderOut:
        return sc.SsoProviderOut(
            slug=p.slug,
            label=p.label,
            issuer=p.issuer,
            client_id=p.client_id,
            scopes=p.scopes,
            allowed_domains=p.allowed_domains,
            enabled=p.enabled,
            auto_create=p.auto_create,
        )

    @router.get("/sso-providers")
    async def list_sso_providers(_: SettingsReader, session: SessionDep) -> list[sc.SsoProviderOut]:
        return [provider_out(p) for p in await q.sso.list_providers(session)]

    @router.post("/sso-providers", status_code=201)
    async def create_sso_provider(
        body: sc.SsoProviderIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SsoProviderOut:
        provider = await q.sso.create_provider(
            session,
            slug=body.slug,
            label=body.label,
            issuer=body.issuer,
            client_id=body.client_id,
            client_secret=body.client_secret,
            scopes=body.scopes,
            allowed_domains=body.allowed_domains,
            enabled=body.enabled,
            auto_create=body.auto_create,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return provider_out(provider)

    @router.patch("/sso-providers/{slug}")
    async def update_sso_provider(
        slug: str,
        body: sc.SsoProviderPatchIn,
        admin: IdpWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.SsoProviderOut:
        provider = await q.sso.update_provider(
            session,
            slug,
            label=body.label,
            client_secret=body.client_secret,
            scopes=body.scopes,
            allowed_domains=body.allowed_domains,
            enabled=body.enabled,
            auto_create=body.auto_create,
            realm_id=INSTANCE_REALM_ID,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return provider_out(provider)

    @router.delete("/sso-providers/{slug}", status_code=204)
    async def delete_sso_provider(
        slug: str, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.sso.delete_provider(
            session, slug, realm_id=INSTANCE_REALM_ID, actor=actor_of(admin), ctx=ctx
        )
        return Response(status_code=204)

    @router.post("/sso-providers/{slug}/test")
    async def test_sso_provider(
        slug: str, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SsoTestOut:
        return sc.SsoTestOut(
            **await q.sso.test_provider(session, slug, actor=actor_of(admin), ctx=ctx)
        )

    async def realm_of_app(session: Any, client_id: str) -> uuid.UUID:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return realm

    @router.get("/projects/{client_id}/sso-providers")
    async def list_project_sso_providers(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> list[sc.SsoProviderOut]:
        realm = await realm_of_app(session, client_id)
        return [provider_out(p) for p in await q.sso.list_providers(session, realm)]

    @router.post("/projects/{client_id}/sso-providers", status_code=201)
    async def create_project_sso_provider(
        client_id: str,
        body: sc.SsoProviderIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.SsoProviderOut:
        provider = await q.sso.create_provider(
            session,
            slug=body.slug,
            label=body.label,
            issuer=body.issuer,
            client_id=body.client_id,
            client_secret=body.client_secret,
            scopes=body.scopes,
            allowed_domains=body.allowed_domains,
            enabled=body.enabled,
            auto_create=body.auto_create,
            realm_id=await realm_of_app(session, client_id),
            actor=actor_of(admin),
            ctx=ctx,
        )
        return provider_out(provider)

    @router.patch("/projects/{client_id}/sso-providers/{slug}")
    async def update_project_sso_provider(
        client_id: str,
        slug: str,
        body: sc.SsoProviderPatchIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.SsoProviderOut:
        provider = await q.sso.update_provider(
            session,
            slug,
            label=body.label,
            client_secret=body.client_secret,
            scopes=body.scopes,
            allowed_domains=body.allowed_domains,
            enabled=body.enabled,
            auto_create=body.auto_create,
            realm_id=await realm_of_app(session, client_id),
            actor=actor_of(admin),
            ctx=ctx,
        )
        return provider_out(provider)

    @router.delete("/projects/{client_id}/sso-providers/{slug}", status_code=204)
    async def delete_project_sso_provider(
        client_id: str, slug: str, admin: ProjectSsoWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.sso.delete_provider(
            session,
            slug,
            realm_id=await realm_of_app(session, client_id),
            actor=actor_of(admin),
            ctx=ctx,
        )
        return Response(status_code=204)

    @router.post("/projects/{client_id}/sso-providers/{slug}/test")
    async def test_project_sso_provider(
        client_id: str, slug: str, admin: ProjectSsoWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SsoTestOut:
        return sc.SsoTestOut(
            **await q.sso.test_provider(
                session,
                slug,
                realm_id=await realm_of_app(session, client_id),
                actor=actor_of(admin),
                ctx=ctx,
            )
        )

    async def retention_out(session: Any, client_id: str) -> sc.RetentionOut:
        realm = await realm_of_app(session, client_id)
        custom = await q.audit_retention.custom(session, realm)
        return sc.RetentionOut(
            days=custom or q.config.audit_retention_days,
            custom=custom is not None,
            default_days=q.config.audit_retention_days,
        )

    @router.get("/projects/{client_id}/audit-retention")
    async def get_project_audit_retention(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> sc.RetentionOut:
        return await retention_out(session, client_id)

    @router.put("/projects/{client_id}/audit-retention")
    async def put_project_audit_retention(
        client_id: str,
        body: sc.RetentionIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.RetentionOut:
        """How long this app's (or group's) activity log is kept, 30 days to 10 years. It applies
        to the whole pool; without a number the default of the instance applies."""
        await q.audit_retention.set(
            session,
            await realm_of_app(session, client_id),
            body.days,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return await retention_out(session, client_id)

    @router.get("/projects/{client_id}/password-login")
    async def get_project_password_login(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> sc.PoolPasswordLoginOut:
        realm = await realm_of_app(session, client_id)
        return sc.PoolPasswordLoginOut(
            enabled=await q.sso.password_login_enabled(session, realm),
            providers=sum(1 for p in await q.sso.list_providers(session, realm) if p.enabled),
        )

    @router.put("/projects/{client_id}/password-login")
    async def put_project_password_login(
        client_id: str,
        body: sc.PasswordLoginIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.PoolPasswordLoginOut:
        """Require single sign-on for this app's or group's people (`enabled: false`), or allow
        passwords again. Refused until a provider of this pool works and you have signed in
        through one yourself. The pool's administrators can always still use a password."""
        await q.sso.set_password_login(
            session,
            body.enabled,
            realm_id=await realm_of_app(session, client_id),
            actor_user_id=admin.user_id,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return await get_project_password_login(client_id, admin, session)

    @router.put("/password-login", status_code=204)
    async def put_password_login(
        body: sc.PasswordLoginIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        """Switch password sign-in off (SSO only) or on. `qauth enable-password-login` reverses
        it from the command line if the identity provider ever breaks."""
        await q.sso.set_password_login(
            session, body.enabled, actor_user_id=admin.user_id, actor=actor_of(admin), ctx=ctx
        )
        return Response(status_code=204)

    # --- role assignments ---

    @router.get("/roles/assignments")
    async def list_assignments(
        _: RoleManager,
        session: SessionDep,
        user_id: uuid.UUID | None = None,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 1000,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[sc.RoleAssignmentOut]:
        rows = await q.rbac.list_assignments(session, user_id=user_id, limit=limit, offset=offset)
        return [
            sc.RoleAssignmentOut(
                user_id=a.user_id, role=a.role, scope_type=a.scope_type, scope_id=a.scope_id
            )
            for a in rows
        ]

    @router.post("/roles/assignments", status_code=201)
    async def assign_role(
        body: sc.RoleAssignmentIn, manager: RoleManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> sc.RoleAssignmentOut:
        await q.rbac.assign(
            session,
            body.user_id,
            body.role,
            Scope(body.scope_type, body.scope_id),
            granter=manager,
            actor=actor_of(manager),
            ctx=ctx,
        )
        return sc.RoleAssignmentOut(**body.model_dump())

    @router.delete("/roles/assignments", status_code=204)
    async def remove_role(
        manager: RoleManagerStepUp,
        session: SessionDep,
        ctx: CtxDep,
        body: sc.RoleAssignmentIn | None = None,
        user_id: uuid.UUID | None = None,
        role: Annotated[str | None, Query(max_length=64)] = None,
        scope_type: Annotated[str, Query(max_length=64, pattern=sc.SCOPE_TYPE)] = "instance",
        scope_id: Annotated[str, Query(max_length=128)] = "",
    ) -> Response:
        """Take a role away. Give `user_id`, `role`, `scope_type` and `scope_id` as query
        parameters (proxies may drop a DELETE body); the JSON body of earlier versions still
        works and wins when both are sent (API-007)."""
        if body is None:
            if user_id is None or not role:
                raise AuthError("invalid_request", status=422)
            body = sc.RoleAssignmentIn(
                user_id=user_id, role=role, scope_type=scope_type, scope_id=scope_id
            )
        scope = Scope(body.scope_type, body.scope_id)
        if not await q.rbac.may_grant(session, manager, body.role, scope):
            raise Forbidden("cannot_grant_more_than_you_hold")  # nor take away what you lack
        await q.rbac.remove(
            session, body.user_id, body.role, scope, actor=actor_of(manager), ctx=ctx
        )
        return Response(status_code=204)

    @router.get("/permissions")
    async def list_permissions(_: RoleManager) -> dict[str, str]:
        """Every permission products have registered, with its description (for the role editor)."""
        return q.registry.describe()

    # --- role definitions ---

    @router.get("/roles")
    async def list_roles(_: RoleManager, session: SessionDep) -> list[sc.RoleOut]:
        return [sc.RoleOut(**r) for r in await q.rbac.list_roles(session)]  # type: ignore[arg-type]

    async def _role_out(session: Any, name: str) -> sc.RoleOut:
        for r in await q.rbac.list_roles(session):
            if r["name"] == name:
                return sc.RoleOut(**r)  # type: ignore[arg-type]
        raise NotFound("role_not_found")

    @router.post("/roles", status_code=201)
    async def create_role(
        body: sc.RoleIn, manager: RoleManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> sc.RoleOut:
        await q.rbac.create_role(
            session,
            body.name,
            body.permissions,
            description=body.description,
            granter=manager,
            actor=actor_of(manager),
            ctx=ctx,
        )
        return await _role_out(session, body.name)

    @router.patch("/roles/{name}")
    async def update_role(
        name: str, body: sc.RolePatchIn, manager: RoleManagerStepUp, session: SessionDep, ctx: CtxDep
    ) -> sc.RoleOut:
        await q.rbac.update_role(
            session,
            name,
            permissions=body.permissions,
            description=body.description,
            granter=manager,
            actor=actor_of(manager),
            ctx=ctx,
        )
        return await _role_out(session, name)

    @router.delete("/roles/{name}", status_code=204)
    async def delete_role(
        name: str, manager: RoleManagerStepUp, session: SessionDep, ctx: CtxDep, force: bool = False
    ) -> Response:
        await q.rbac.delete_role(
            session, name, force=force, granter=manager, actor=actor_of(manager), ctx=ctx
        )
        return Response(status_code=204)

    # --- health and metrics (permission qauth.audit.read) ---

    @router.get("/health")
    async def admin_health(_: AuditReaderPlain, session: SessionDep) -> dict[str, Any]:
        return await q.ops.health(session)

    @router.get("/metrics")
    async def metrics(_: AuditReaderPlain, session: SessionDep) -> Response:
        return Response(await q.ops.metrics(session), media_type="text/plain; version=0.0.4")

    # --- audit ---

    async def audit_scope_guard(
        request: Request,
        principal: Annotated[Principal, Depends(kit._current)],
        session: SessionDep,
        scope_type: Annotated[Text | None, Query(max_length=64)] = None,
        scope_id: Annotated[Text | None, Query(max_length=128)] = None,
    ) -> Principal:
        """`qauth.audit.read` at the instance sees everything. At a scope it sees that scope."""
        where = Scope(scope_type, scope_id or "") if scope_type else Scope()
        await q.rbac.require(session, principal, "qauth.audit.read", where)
        return principal

    AuditReader = Annotated[Principal, Depends(audit_scope_guard)]

    async def fetch_audit(session: Any, **filters: Any) -> list[AuditLog]:
        return await q.audit.query(session, **filters)

    @router.get("/audit")
    async def read_audit(
        principal: AuditReader,
        session: ReadSessionDep,
        event: Annotated[Text | None, Query(max_length=64)] = None,
        outcome: Annotated[str | None, Query(pattern="^(success|failure)$")] = None,
        actor_id: Annotated[Text | None, Query(max_length=64)] = None,
        target_id: Annotated[Text | None, Query(max_length=64)] = None,
        scope_type: Annotated[Text | None, Query(max_length=64)] = None,
        scope_id: Annotated[Text | None, Query(max_length=128)] = None,
        before_id: Annotated[int | None, Query(ge=1)] = None,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 100,
    ) -> sc.AuditPage:
        if scope_id and not scope_type:
            raise AuthError("invalid_request", status=422)
        rows = await fetch_audit(
            session,
            realm_id=principal.realm_id,  # one pool's rows: QAuth's administrators see their own
            event=event,
            outcome=outcome,
            actor_id=actor_id,
            target_id=target_id,
            scope_type=scope_type,
            scope_id=scope_id if scope_type else None,
            before_id=before_id,
            limit=limit,
        )
        return sc.AuditPage(
            items=[_audit_out(r) for r in rows],
            next_before_id=rows[-1].id if len(rows) == limit else None,
        )

    @router.get("/audit/export")
    async def export_audit(
        principal: AuditReader,
        session: SessionDep,
        ctx: CtxDep,
        format: Annotated[str, Query(pattern="^(csv|json)$")] = "csv",
        event: Annotated[Text | None, Query(max_length=64)] = None,
        outcome: Annotated[str | None, Query(pattern="^(success|failure)$")] = None,
        scope_type: Annotated[Text | None, Query(max_length=64)] = None,
        scope_id: Annotated[Text | None, Query(max_length=128)] = None,
    ) -> Response:
        q.stepup.require(principal)  # SEC-147
        rows = await fetch_audit(
            session,
            realm_id=principal.realm_id,
            event=event,
            outcome=outcome,
            scope_type=scope_type,
            scope_id=scope_id if scope_type else None,
            limit=1000,
        )
        # SRV-070: each page is rendered at once (CSV text or one JSON string per row) and the
        # ORM rows are dropped, so only the rendered text is held, never 10000 mapped objects
        built = AuditCsv() if format == "csv" else None
        pieces: list[str] = []

        def take(page: Sequence[AuditLog]) -> None:
            if built is not None:
                built.add(page, room=MAX_EXPORT_ROWS - built.rows)
            else:
                pieces.extend(_audit_out(r).model_dump_json() for r in page[: MAX_EXPORT_ROWS - len(pieces)])

        take(rows)
        while len(rows) == 1000 and (built.rows if built is not None else len(pieces)) < MAX_EXPORT_ROWS:
            rows = await fetch_audit(
                session,
                realm_id=principal.realm_id,
                event=event,
                outcome=outcome,
                scope_type=scope_type,
                scope_id=scope_id if scope_type else None,
                limit=1000,
                before_id=rows[-1].id,
            )
            take(rows)
        await record_export(
            session,
            principal,
            ctx,
            "audit",
            format=format,
            rows=built.rows if built is not None else len(pieces),
            scope_type=scope_type,
            scope_id=scope_id if scope_type else None,
        )
        if format == "json":
            return Response(
                '{"items":[' + ",".join(pieces) + '],"next_before_id":null}',
                media_type="application/json",
                headers={"Content-Disposition": 'attachment; filename="audit.json"', "Cache-Control": "no-store"},
            )
        assert built is not None
        return Response(
            built.text(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="audit.csv"', "Cache-Control": "no-store"},
        )

    # --- a person's own history ---

    me_router = APIRouter(prefix="/me", tags=["auth"])

    @me_router.get("/history")
    async def my_history(
        principal: UserSession,
        session: SessionDep,
        before_id: Annotated[int | None, Query(ge=1)] = None,
        limit: Annotated[int, Query(ge=1, le=sc.PAGE_MAX)] = 50,
    ) -> sc.HistoryPage:
        """The caller's own sign-ins and security changes (never anyone else's)."""
        rows = await q.audit.history_for_user(
            session, principal.user_id, before_id=before_id, limit=limit
        )
        return sc.HistoryPage(
            items=[
                sc.HistoryRowOut(
                    id=r.id,
                    occurred_at=r.occurred_at,
                    event=r.event,
                    outcome=r.outcome,
                    ip=r.ip,
                    user_agent=r.user_agent,
                )
                for r in rows
            ],
            next_before_id=rows[-1].id if len(rows) == limit else None,
        )

    return router, me_router
