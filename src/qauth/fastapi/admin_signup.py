# SPDX-License-Identifier: Apache-2.0
"""Routes of admin: signup (split out of admin.py, REPO-031)."""

import uuid
from typing import Annotated, Any

from sqlalchemy import select

from fastapi import Query, Response

from ..audit import Events
from ..errors import Conflict, NotFound
from ..models import (
    ProjectMember,
    User,
)
from . import schemas as sc


def install(d: Any) -> None:
    """Add these routes. `d` carries what the builder has made so far."""
    CtxDep = d.CtxDep
    IdpWriter = d.IdpWriter
    Manager = d.Manager
    ProjectGroupWriter = d.ProjectGroupWriter
    ProjectSettingsReader = d.ProjectSettingsReader
    ProjectSettingsWriter = d.ProjectSettingsWriter
    ProjectSsoReader = d.ProjectSsoReader
    ProjectSsoWriter = d.ProjectSsoWriter
    ProjectUserReader = d.ProjectUserReader
    ProjectUserWriter = d.ProjectUserWriter
    SessionDep = d.SessionDep
    SettingsReader = d.SettingsReader
    SettingsWriter = d.SettingsWriter
    actor_of = d.actor_of
    member_target = d.member_target
    own_user = d.own_user
    require_group_admin = d.require_group_admin
    q = d.q
    realm_of_app = d.realm_of_app
    router = d.router

    # --- who may sign up (settings permission, step-up for changes) ---

    @router.get("/signup")
    async def get_signup(_: SettingsReader, session: SessionDep) -> sc.SignupSettingsOut:
        return sc.SignupSettingsOut(**await q.signup.settings(session))

    @router.put("/signup")
    async def put_signup(
        body: sc.SignupIO, admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SignupSettingsOut:
        return sc.SignupSettingsOut(
            **await q.signup.update(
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
        # SEC-171: the group's own choices (access, MFA, email, password rules, sign-in providers)
        # are for someone who administers every app of the group; one app's extras stay per app
        if any(v is not None for v in (body.access, body.mfa, body.sso, body.email, body.password)):
            realm = await q.realms.of_client(session, client_id)
            if realm is not None:
                await require_group_admin(session, realm, admin)
        return sc.ProjectViewOut(
            **await q.projects.update(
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
            )
        )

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
        # SEC-142: the break-glass is for a pool's administrator who is locked out (or a pool with
        # none). In a pool that has administrators, anyone else's lost password is theirs to reset.
        # SEC-434: an unknown address gets the same answer as a known non-administrator, so the
        # reply does not tell who belongs to the pool.
        admins = await pool_administrators(session, realm)
        if admins and (user is None or user.id not in admins):
            raise Conflict("pool_has_administrator")
        if user is None:
            raise NotFound("user_not_found")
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
        limit: Annotated[
            int, Query(ge=1, le=sc.PAGE_MAX)
        ] = 500,  # SRV-068: the page of members returned
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[sc.MemberOut]:
        # The answer is the same whether or not the email belongs to an account (no way to probe
        # which addresses exist); the caller sees who is in the project in the list it gets back.
        user = await q.accounts.get_by_email(
            session, body.email, await q.realms.of_client(session, client_id) or admin.realm_id
        )
        if user is not None:
            if (
                not body.administrator
            ):  # SEC-441: this route may not demote what PUT and DELETE guard
                held = await session.get(ProjectMember, (user.id, client_id))
                if held is not None and held.is_admin:
                    await member_target(session, admin, client_id, user.id)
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
        admin: ProjectGroupWriter,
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
        admin: ProjectGroupWriter,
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
