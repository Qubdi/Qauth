# SPDX-License-Identifier: Apache-2.0
"""Authorization: roles assigned per scope, checked live on every call.

Because `can` reads the assignments from the database each time, a role change applies on the
very next request: no sign-out, no cache to wait for.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from . import events
from .audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from .config import RequestContext
from .errors import AuthError, Forbidden, NotFound
from .models import RoleAssignment, User
from .principal import Principal
from .rbac import RegistryError, matches

if TYPE_CHECKING:
    from .app import Qauth


@dataclass(frozen=True)
class Scope:
    """Where a role applies: the whole instance, or a resource such as a workspace or project."""

    type: str = "instance"
    id: str = ""


INSTANCE = Scope()


def _pairs(scope: Scope, parents: Iterable[Scope]) -> set[tuple[str, str]]:
    return {
        (INSTANCE.type, INSTANCE.id),
        (scope.type, scope.id),
        *((p.type, p.id) for p in parents),
    }


class Rbac:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- reading ----

    async def roles_in(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        scope: Scope = INSTANCE,
        parents: Sequence[Scope] = (),
    ) -> set[str]:
        """The roles a user holds that apply at `scope` (their own, a parent's, or instance-wide)."""
        wanted = _pairs(scope, parents)
        rows = await session.execute(
            select(RoleAssignment.role, RoleAssignment.scope_type, RoleAssignment.scope_id).where(
                RoleAssignment.user_id == user_id
            )
        )
        return {role for role, st, sid in rows.all() if (st, sid) in wanted}

    async def effective_patterns(
        self,
        session: AsyncSession,
        principal: Principal,
        scope: Scope = INSTANCE,
        parents: Sequence[Scope] = (),
    ) -> frozenset[str]:
        """Permission patterns the person's roles grant at `scope` (what a UI can show)."""
        if principal.is_admin:
            return frozenset({"*"})
        roles = await self.roles_in(session, principal.user_id, scope, parents)
        return frozenset(p for r in roles for p in self.q.registry.role_patterns(r))

    async def can(
        self,
        session: AsyncSession,
        principal: Principal,
        permission: str,
        scope: Scope = INSTANCE,
        parents: Sequence[Scope] = (),
        *,
        allow_restricted: bool = False,
    ) -> bool:
        """May this person (or API token) do `permission` at `scope`? Pass the containing scopes
        in `parents` (project -> workspace) so a workspace role covers its projects. Unknown
        permission names raise, so a typo cannot silently deny everything."""
        if not self.q.registry.is_known(permission):
            raise RegistryError(f"unknown permission {permission!r}")
        if principal.restricted and not allow_restricted:
            return False
        if principal.kind == "token":
            if principal.scopes is None or not matches(principal.scopes, permission):
                return False
            if principal.bound_scope is not None:
                bound = Scope(*principal.bound_scope)
                if bound != scope and bound not in parents:
                    return False
        if principal.is_admin:
            return True
        roles = await self.roles_in(session, principal.user_id, scope, parents)
        return self.q.registry.role_grants(roles, permission)

    async def require(
        self,
        session: AsyncSession,
        principal: Principal,
        permission: str,
        scope: Scope = INSTANCE,
        parents: Sequence[Scope] = (),
        *,
        allow_restricted: bool = False,
    ) -> None:
        """Like `can`, but raises Forbidden. A restricted principal gets `mfa_enrollment_required`
        so the client knows to send them to enrollment."""
        if principal.restricted and not allow_restricted:
            raise Forbidden("mfa_enrollment_required")
        if not await self.can(
            session, principal, permission, scope, parents, allow_restricted=allow_restricted
        ):
            raise Forbidden()

    # ---- changing ----

    async def list_assignments(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID | None = None,
        scope: Scope | None = None,
    ) -> list[RoleAssignment]:
        stmt = select(RoleAssignment).order_by(
            RoleAssignment.scope_type, RoleAssignment.scope_id, RoleAssignment.role
        )
        if user_id is not None:
            stmt = stmt.where(RoleAssignment.user_id == user_id)
        if scope is not None:
            stmt = stmt.where(
                RoleAssignment.scope_type == scope.type, RoleAssignment.scope_id == scope.id
            )
        return list((await session.execute(stmt)).scalars().all())

    async def _may_grant(
        self,
        session: AsyncSession,
        granter: Principal,
        role: str,
        scope: Scope,
        parents: Sequence[Scope],
    ) -> bool:
        """No privilege escalation: you can only hand out a role whose permissions you hold."""
        if granter.is_admin:
            return True
        held = await self.effective_patterns(session, granter, scope, parents)
        return all(matches(held, p) for p in self.q.registry.role_patterns(role))

    async def may_grant(
        self,
        session: AsyncSession,
        granter: Principal,
        role: str,
        scope: Scope = INSTANCE,
        parents: Sequence[Scope] = (),
    ) -> bool:
        """Whether `granter` holds everything `role` would give (the no-escalation rule)."""
        return await self._may_grant(session, granter, role, scope, parents)

    async def assign(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        role: str,
        scope: Scope = INSTANCE,
        *,
        granter: Principal | None = None,
        parents: Sequence[Scope] = (),
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> bool:
        """Give someone a role at a scope. Returns False if they already had it. Pass `granter`
        (the caller) to enforce that nobody grants more than they hold."""
        q = self.q
        if not q.registry.has_role(role):
            raise AuthError("unknown_role", status=422)
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if granter is not None and not await self._may_grant(
            session, granter, role, scope, parents
        ):
            raise Forbidden("cannot_grant_more_than_you_hold")
        exists = (
            await session.execute(
                select(RoleAssignment.id).where(
                    RoleAssignment.user_id == user_id,
                    RoleAssignment.role == role,
                    RoleAssignment.scope_type == scope.type,
                    RoleAssignment.scope_id == scope.id,
                )
            )
        ).first()
        if exists is not None:
            await (
                session.commit()
            )  # nothing to save; releases the row lock without expiring objects
            return False
        try:  # the savepoint only matters if two requests assign the same role at once
            async with session.begin_nested():
                session.add(
                    RoleAssignment(
                        user_id=user_id, role=role, scope_type=scope.type, scope_id=scope.id
                    )
                )
        except IntegrityError:
            return False
        q.accounts.start_mfa_grace(user, role)
        q.audit.write(
            session,
            Events.ROLE_ASSIGNED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user_id),
            scope_type=scope.type,
            scope_id=scope.id,
            details={"role": role},
        )
        await session.commit()
        await q.events.emit(
            events.ROLE_CHANGED,
            user_id=user_id,
            role=role,
            scope_type=scope.type,
            scope_id=scope.id,
            action="assigned",
        )
        return True

    async def remove(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        role: str,
        scope: Scope = INSTANCE,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> bool:
        """Take a role away. Returns False if they did not have it."""
        q = self.q
        result = await session.execute(
            delete(RoleAssignment).where(
                RoleAssignment.user_id == user_id,
                RoleAssignment.role == role,
                RoleAssignment.scope_type == scope.type,
                RoleAssignment.scope_id == scope.id,
            )
        )
        if not result.rowcount:  # type: ignore[attr-defined]
            await (
                session.commit()
            )  # nothing to save; releases the row lock without expiring objects
            return False
        q.audit.write(
            session,
            Events.ROLE_REMOVED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=str(user_id),
            scope_type=scope.type,
            scope_id=scope.id,
            details={"role": role},
        )
        await session.commit()
        await q.events.emit(
            events.ROLE_CHANGED,
            user_id=user_id,
            role=role,
            scope_type=scope.type,
            scope_id=scope.id,
            action="removed",
        )
        return True
