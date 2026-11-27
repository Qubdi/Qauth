# SPDX-License-Identifier: Apache-2.0
"""Routes of admin: audit (split out of admin.py, REPO-031)."""

import uuid
from collections.abc import Sequence
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response

from ..audit import AuditCsv
from ..authz import Scope
from ..errors import AuthError, Forbidden, NotFound
from ..models import (
    AuditLog,
)
from ..principal import Principal
from . import schemas as sc
from .admin_common import (
    MAX_EXPORT_ROWS,
    Text,
    _audit_out,
)


def install(d: Any) -> None:
    """Add these routes. `d` carries what the builder has made so far."""
    AuditReaderPlain = d.AuditReaderPlain
    CtxDep = d.CtxDep
    ReadSessionDep = d.ReadSessionDep
    RoleManager = d.RoleManager
    RoleManagerStepUp = d.RoleManagerStepUp
    SessionDep = d.SessionDep
    UserSession = d.UserSession
    actor_of = d.actor_of
    fetch_audit = d.fetch_audit
    kit = d.kit
    q = d.q
    record_export = d.record_export
    router = d.router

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
        name: str,
        body: sc.RolePatchIn,
        manager: RoleManagerStepUp,
        session: SessionDep,
        ctx: CtxDep,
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
                pieces.extend(
                    _audit_out(r).model_dump_json() for r in page[: MAX_EXPORT_ROWS - len(pieces)]
                )

        take(rows)
        while (
            len(rows) == 1000
            and (built.rows if built is not None else len(pieces)) < MAX_EXPORT_ROWS
        ):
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
                headers={
                    "Content-Disposition": 'attachment; filename="audit.json"',
                    "Cache-Control": "no-store",
                },
            )
        assert built is not None
        return Response(
            built.text(),
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="audit.csv"',
                "Cache-Control": "no-store",
            },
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

    d.me_router = me_router
