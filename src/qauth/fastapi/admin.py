# SPDX-License-Identifier: Apache-2.0
"""Admin and audit endpoints. Like kit.py, this file must not use postponed annotations."""

import uuid
from types import SimpleNamespace
from typing import Annotated, Any

from sqlalchemy import select

from fastapi import APIRouter, Depends

from ..audit import Actor, Events
from ..authz import APP_ADMIN_ROLE, Scope
from ..config import RequestContext
from ..errors import Conflict, Forbidden, NotFound
from ..models import (
    AuditLog,
    ProjectMember,
    User,
)
from ..principal import Principal
from .admin_audit import install as install_audit
from .admin_common import (  # noqa: F401  (the names this module has always offered)
    MAX_EXPORT_ROWS,
    PROJECT_INVITE_MAX_USES,
    Text,
    _admin_out,
    _audit_out,
    _is_project_invitation,
    _no_nul,
)
from .admin_idp import install as install_idp
from .admin_projects import install as install_projects
from .admin_signup import install as install_signup
from .admin_users import install as install_users


def build_admin_router(kit: Any) -> tuple[APIRouter, APIRouter]:
    """Returns the `/admin` router and the `/me` router."""
    q = kit.q
    SessionDep, CtxDep, UserSession = kit.SessionDep, kit.CtxDep, kit.UserSession
    ReadSessionDep = (
        kit.ReadSessionDep
    )  # a read replica, when there is one: only for routes that just read

    # used by routes in several places below, so they are made first
    async def realm_of_app(session: Any, client_id: str) -> uuid.UUID:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return realm

    async def fetch_audit(session: Any, **filters: Any) -> list[AuditLog]:
        return await q.audit.query(session, **filters)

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

    # --- users: routes are in admin_users.py ---
    d = SimpleNamespace(
        AuditReaderPlain=AuditReaderPlain,
        CtxDep=CtxDep,
        Manager=Manager,
        ManagerStepUp=ManagerStepUp,
        ReadSessionDep=ReadSessionDep,
        SessionDep=SessionDep,
        actor_of=actor_of,
        credential_target=credential_target,
        kit=kit,
        own_user=own_user,
        q=q,
        record_export=record_export,
        router=router,
        target_of=target_of,
    )
    install_users(d)
    IdpWriter = d.IdpWriter
    ProjectAuditor = d.ProjectAuditor
    ProjectInviter = d.ProjectInviter
    ProjectInviterWriter = d.ProjectInviterWriter
    ProjectSettingsReader = d.ProjectSettingsReader
    ProjectSettingsWriter = d.ProjectSettingsWriter
    ProjectSsoReader = d.ProjectSsoReader
    ProjectSsoWriter = d.ProjectSsoWriter
    ProjectUserReader = d.ProjectUserReader
    ProjectUserWriter = d.ProjectUserWriter
    SettingsReader = d.SettingsReader
    SettingsWriter = d.SettingsWriter
    manage_settings = d.manage_settings
    # --- signup: routes are in admin_signup.py ---
    d = SimpleNamespace(
        CtxDep=CtxDep,
        IdpWriter=IdpWriter,
        Manager=Manager,
        ProjectSettingsReader=ProjectSettingsReader,
        ProjectSettingsWriter=ProjectSettingsWriter,
        ProjectSsoReader=ProjectSsoReader,
        ProjectSsoWriter=ProjectSsoWriter,
        ProjectUserReader=ProjectUserReader,
        ProjectUserWriter=ProjectUserWriter,
        SessionDep=SessionDep,
        SettingsReader=SettingsReader,
        SettingsWriter=SettingsWriter,
        actor_of=actor_of,
        member_target=member_target,
        own_user=own_user,
        q=q,
        realm_of_app=realm_of_app,
        router=router,
    )
    install_signup(d)
    # --- projects: routes are in admin_projects.py ---
    d = SimpleNamespace(
        CtxDep=CtxDep,
        IdpWriter=IdpWriter,
        ProjectAuditor=ProjectAuditor,
        ProjectInviter=ProjectInviter,
        ProjectInviterWriter=ProjectInviterWriter,
        ProjectSettingsReader=ProjectSettingsReader,
        ProjectSettingsWriter=ProjectSettingsWriter,
        ReadSessionDep=ReadSessionDep,
        SessionDep=SessionDep,
        SettingsReader=SettingsReader,
        SettingsWriter=SettingsWriter,
        actor_of=actor_of,
        fetch_audit=fetch_audit,
        manage_settings=manage_settings,
        q=q,
        record_export=record_export,
        router=router,
    )
    install_projects(d)
    InstanceAdminReader = d.InstanceAdminReader
    # --- idp: routes are in admin_idp.py ---
    d = SimpleNamespace(
        CtxDep=CtxDep,
        IdpWriter=IdpWriter,
        InstanceAdminReader=InstanceAdminReader,
        ProjectSsoReader=ProjectSsoReader,
        ProjectSsoWriter=ProjectSsoWriter,
        SessionDep=SessionDep,
        SettingsReader=SettingsReader,
        SettingsWriter=SettingsWriter,
        actor_of=actor_of,
        q=q,
        realm_of_app=realm_of_app,
        router=router,
    )
    install_idp(d)
    # --- audit: routes are in admin_audit.py ---
    d = SimpleNamespace(
        AuditReaderPlain=AuditReaderPlain,
        CtxDep=CtxDep,
        ReadSessionDep=ReadSessionDep,
        RoleManager=RoleManager,
        RoleManagerStepUp=RoleManagerStepUp,
        SessionDep=SessionDep,
        UserSession=UserSession,
        actor_of=actor_of,
        fetch_audit=fetch_audit,
        kit=kit,
        q=q,
        record_export=record_export,
        router=router,
    )
    install_audit(d)
    me_router = d.me_router

    return router, me_router
