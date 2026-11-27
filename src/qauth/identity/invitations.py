# SPDX-License-Identifier: Apache-2.0
"""Invitations: create, list, revoke and redeem (split out of accounts.py, REPO-031)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError, NotFound
from ..models import (
    INSTANCE_REALM_ID,
    Invitation,
    InvitationRedemption,
    User,
)
from ..tokens import hash_token, new_opaque_token

if TYPE_CHECKING:
    from ..app import Qauth
from .accounts import (
    BULK_INVITE_MAX,
    INVITE_PREFIX,
    BulkInviteResult,
    normalize_email,
)


class Invitations:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def create(
        self,
        session: AsyncSession,
        *,
        role: str | None = None,
        scope_type: str = "instance",
        scope_id: str = "",
        make_admin: bool = False,
        project_admin: bool = False,
        email: str | None = None,
        ttl_days: int | None = None,
        max_uses: int = 1,
        send_email: bool = False,
        project: str | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        commit: bool = True,
    ) -> tuple[Invitation, str]:
        """Returns the invitation and its link token. The token is shown once; only its hash is
        stored. `commit=False` leaves the commit to the caller (bulk invitations, SRV-073)."""
        cfg = self.q.config
        await self.q.rbac.sync_roles(session)
        if role is not None and not self.q.registry.has_role(role):
            raise AuthError("unknown_role", status=422)
        if project is not None and role is not None:
            raise AuthError("invalid_invitation_scope", status=422)  # an app keeps its own roles
        if project_admin and project is None:
            raise AuthError("invalid_invitation_scope", status=422)
        if not 1 <= max_uses <= 10_000:
            raise AuthError("invalid_max_uses", status=422)
        if project is not None and not await self.q.projects.exists(session, project):
            raise AuthError("unknown_project", status=422)
        days = cfg.invite_ttl_days if ttl_days is None else ttl_days
        if not 0 < days <= 365:
            raise AuthError("invalid_ttl", status=422)
        token = INVITE_PREFIX + new_opaque_token()
        now = self.q.clock()
        realm_id = INSTANCE_REALM_ID
        if project is not None:
            realm_id = await self.q.realms.of_client(session, project) or INSTANCE_REALM_ID
        inv = Invitation(
            token_hash=hash_token(token),
            email=normalize_email(email) if email else None,
            role=role,
            scope_type=scope_type,
            scope_id=scope_id,
            make_admin=make_admin,
            project_admin=project_admin,
            project=project,
            realm_id=realm_id,
            expires_at=now + timedelta(days=days),
            max_uses=max_uses,
            created_by=uuid.UUID(actor.id) if actor.id else None,
            created_at=now,
        )
        session.add(inv)
        if send_email and inv.email and await self.q.email.enabled(session, project=project):
            link = await self.q.recovery.mail_link(
                session, "invite", token, "/register", "invite", client_id=project
            )
            self.q.email.queue(
                session,
                inv.email,
                "You have been invited",
                f"You have been invited. Open this link to create your account:\n\n{link}",
                project=project,
                realm_id=inv.realm_id,
            )
            inv.emailed = True
        await session.flush()
        self.q.audit.write(
            session,
            Events.INVITATION_CREATED,
            actor=actor,
            ctx=ctx,
            target_type="invitation",
            target_id=str(inv.id),
            details={
                "role": role,
                "make_admin": make_admin,
                "project_admin": project_admin,
                "max_uses": max_uses,
                "bound": bool(email),
            },
        )
        if commit:
            await session.commit()
        return inv, token

    async def create_many(
        self,
        session: AsyncSession,
        addresses: list[str],
        *,
        role: str | None = None,
        scope_type: str = "instance",
        scope_id: str = "",
        ttl_days: int | None = None,
        send_email: bool = False,
        project: str | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> list[BulkInviteResult]:
        """One single-use invitation, bound to its address, for each address. A bad address, one
        that repeats, one that already has an account in the pool and one with a live invitation
        for the same place are reported and skipped; the rest go ahead. Never makes administrators."""
        if len(addresses) > BULK_INVITE_MAX:
            raise AuthError("too_many_rows", status=422)
        realm_id = INSTANCE_REALM_ID
        if project:
            found = await self.q.realms.of_client(session, project)
            if found is None:
                raise NotFound("not_found")
            realm_id = found
        out: list[BulkInviteResult] = []
        seen: set[str] = set()
        for raw in addresses:
            try:
                email = normalize_email(raw)
            except AuthError:
                out.append(BulkInviteResult(raw[:320], "failed", "invalid_email"))
                continue
            if email in seen:
                out.append(BulkInviteResult(email, "skipped", "duplicate_in_list"))
                continue
            seen.add(email)
            has_account = await session.execute(
                select(User.id).where(User.realm_id == realm_id, User.email == email)
            )
            if has_account.first() is not None:
                out.append(BulkInviteResult(email, "skipped", "already_has_account"))
                continue
            live = await session.execute(
                select(Invitation.id).where(
                    Invitation.email == email,
                    Invitation.project.is_(None)
                    if project is None
                    else Invitation.project == project,
                    Invitation.revoked_at.is_(None),
                    Invitation.expires_at > self.q.clock(),
                    Invitation.uses < Invitation.max_uses,
                )
            )
            if live.first() is not None:
                out.append(BulkInviteResult(email, "skipped", "already_invited"))
                continue
            try:
                # one savepoint per address, one commit for the batch (SRV-073): a failed row
                # leaves the earlier ones in place
                async with session.begin_nested():
                    inv, token = await self.create(
                        session,
                        role=role,
                        scope_type=scope_type,
                        scope_id=scope_id,
                        email=email,
                        ttl_days=ttl_days,
                        send_email=send_email,
                        project=project,
                        actor=actor,
                        ctx=ctx,
                        commit=False,
                    )
            except AuthError as err:
                out.append(BulkInviteResult(email, "failed", err.code))
                continue
            out.append(
                BulkInviteResult(
                    email, "invited", invitation_id=inv.id, token=None if inv.emailed else token
                )
            )
        await session.commit()
        return out

    async def list(
        self,
        session: AsyncSession,
        *,
        active_only: bool = False,
        project: str | None = None,
        limit: int | None = None,
        offset: int = 0,
        invitation_id: uuid.UUID | None = None,
        instance_only: bool = False,
    ) -> list[Invitation]:
        """Newest first. `project` keeps only invitations made for that app (filtered in SQL,
        SRV-035); `limit` and `offset` page the list (SRV-051); both default to everything."""
        stmt = select(Invitation).order_by(Invitation.created_at.desc(), Invitation.id)
        if project is not None:
            stmt = stmt.where(
                Invitation.project == project,
                Invitation.scope_type == "project",
                Invitation.scope_id == project,
            )
        if instance_only:  # SEC-108: QAuth's own page lists QAuth's own invitations, not an app's
            stmt = stmt.where(
                Invitation.project.is_(None),
                or_(Invitation.realm_id == INSTANCE_REALM_ID, Invitation.realm_id.is_(None)),
            )
        if invitation_id is not None:
            stmt = stmt.where(Invitation.id == invitation_id)
        if limit is not None:
            stmt = stmt.limit(limit).offset(offset)
        if active_only:
            stmt = stmt.where(
                Invitation.revoked_at.is_(None),
                Invitation.expires_at > self.q.clock(),
                Invitation.uses < Invitation.max_uses,
            )
        return list((await session.execute(stmt)).scalars().all())

    async def redemptions(
        self,
        session: AsyncSession,
        invitation_id: uuid.UUID,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[tuple[InvitationRedemption, User | None]]:
        stmt = (
            select(InvitationRedemption, User)
            .join(User, User.id == InvitationRedemption.user_id, isouter=True)
            .where(InvitationRedemption.invitation_id == invitation_id)
            .order_by(InvitationRedemption.redeemed_at, InvitationRedemption.id)
        )
        if limit is not None:  # SRV-051
            stmt = stmt.limit(limit).offset(offset)
        rows = await session.execute(stmt)
        return [(r, u) for r, u in rows.all()]

    async def revoke(
        self,
        session: AsyncSession,
        invitation_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        instance_only: bool = False,
    ) -> None:
        inv = await session.get(Invitation, invitation_id, with_for_update=True)
        if inv is None or (
            instance_only
            and (inv.project is not None or inv.realm_id not in (None, INSTANCE_REALM_ID))
        ):
            raise NotFound("invitation_not_found")
        if inv.revoked_at is None:
            inv.revoked_at = self.q.clock()
            self.q.audit.write(
                session,
                Events.INVITATION_REVOKED,
                actor=actor,
                ctx=ctx,
                target_type="invitation",
                target_id=str(inv.id),
            )
        await session.commit()
