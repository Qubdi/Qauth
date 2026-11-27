# SPDX-License-Identifier: Apache-2.0
"""Routes of admin: projects (split out of admin.py, REPO-031)."""

import uuid
from typing import Annotated, Any

from fastapi import Depends, Query, Response

from ..audit import CATEGORIES, AuditCsv
from ..authz import APP_ADMIN_ROLE, Scope
from ..errors import AuthError, Forbidden, NotFound
from ..models import (
    INSTANCE_REALM_ID,
    AuditLog,
)
from ..principal import Principal
from . import schemas as sc
from .admin_common import (
    MAX_EXPORT_ROWS,
    PROJECT_INVITE_MAX_USES,
    Text,
    _audit_out,
    _is_project_invitation,
)


def install(d: Any) -> None:
    """Add these routes. `d` carries what the builder has made so far."""
    CtxDep = d.CtxDep
    IdpWriter = d.IdpWriter
    ProjectAuditor = d.ProjectAuditor
    ProjectInviter = d.ProjectInviter
    ProjectInviterWriter = d.ProjectInviterWriter
    ProjectSettingsReader = d.ProjectSettingsReader
    ProjectSettingsWriter = d.ProjectSettingsWriter
    ReadSessionDep = d.ReadSessionDep
    SessionDep = d.SessionDep
    SettingsReader = d.SettingsReader
    SettingsWriter = d.SettingsWriter
    actor_of = d.actor_of
    fetch_audit = d.fetch_audit
    manage_settings = d.manage_settings
    q = d.q
    record_export = d.record_export
    router = d.router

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
            headers={
                "Content-Disposition": 'attachment; filename="activity.csv"',
                "Cache-Control": "no-store",
            },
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
        realm = await q.realms.create_group(session, body.name, actor=actor_of(admin), ctx=ctx)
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

    d.InstanceAdminReader = InstanceAdminReader
