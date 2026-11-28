# SPDX-License-Identifier: Apache-2.0
"""Authorization: roles assigned per scope, checked live on every call.

Because `can` reads the assignments from the database each time, a role change applies on the
very next request: no sign-out, no cache to wait for.

Roles are only for the people who run QAuth itself. An app's or group's own administrators are not
given a role: a flag on their membership of the app (`ProjectMember.is_admin`) counts as the built-in
`admin` role at that app's scope (`Scope("project", client_id)`), and nothing else is held there.
"""

from __future__ import annotations

import re
import time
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
from .errors import AuthError, Conflict, Forbidden, NotFound
from .invalidation import ROLES
from .models import INSTANCE_REALM_ID, CustomRole, ProjectMember, RoleAssignment, User
from .principal import Principal
from .tenancy.rbac import RegistryError, matches

if TYPE_CHECKING:
    from .app import Qauth


@dataclass(frozen=True)
class Scope:
    """Where a role applies: the whole instance, or a resource such as a workspace or project."""

    type: str = "instance"
    id: str = ""


INSTANCE = Scope()
APP_ADMIN_ROLE = "admin"  # what the administrator flag of an app stands for


def _pairs(scope: Scope, parents: Iterable[Scope]) -> set[tuple[str, str]]:
    return {
        (INSTANCE.type, INSTANCE.id),
        (scope.type, scope.id),
        *((p.type, p.id) for p in parents),
    }


CUSTOM_ROLE_REFRESH = 10.0  # seconds before a process re-reads admin-defined roles
_ROLE_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
# `/roles/assignments` is a route of its own; a role with this name could never be deleted.
_RESERVED_ROLE_NAMES = frozenset({"assignments"})


class Rbac:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self._custom_loaded = float("-inf")

    # ---- custom roles (created by admins, stored in the database) ----

    async def load_custom_roles(self, session: AsyncSession) -> None:
        rows = (await session.execute(select(CustomRole))).scalars().all()
        self.q.registry.replace_custom({r.name: r.permissions for r in rows})
        self._custom_loaded = time.monotonic()

    def forget_roles(self) -> None:
        """Read the roles administrators defined again on the next use (another copy changed one)."""
        self._custom_loaded = float("-inf")

    async def sync_roles(self, session: AsyncSession) -> None:
        """Pick up roles created or changed by another process (at most every 10 s); changes made
        by this process apply at once."""
        if time.monotonic() - self._custom_loaded > CUSTOM_ROLE_REFRESH:
            await self.load_custom_roles(session)

    async def list_roles(self, session: AsyncSession) -> list[dict[str, object]]:
        await self.load_custom_roles(session)
        descriptions = {
            r.name: r.description for r in (await session.execute(select(CustomRole))).scalars()
        }
        reg = self.q.registry
        return [
            {
                "name": name,
                "builtin": reg.is_builtin(name),
                "description": descriptions.get(name, ""),
                "permissions": sorted(reg.role_patterns(name)),
            }
            for name in reg.roles()
        ]

    async def _check_may_hold(
        self, session: AsyncSession, granter: Principal | None, permissions: Iterable[str]
    ) -> None:
        if granter is None:
            return
        permissions = list(permissions)
        if (
            granter.kind == "token"
        ):  # a narrow API token holds only its scopes, whatever its owner may do
            scopes = granter.scopes or frozenset()
            if not all(matches(scopes, p) for p in permissions):
                raise Forbidden("cannot_grant_more_than_you_hold")
        if granter.is_admin:
            return
        held = await self.effective_patterns(session, granter)
        if not all(matches(held, p) for p in permissions):
            raise Forbidden("cannot_grant_more_than_you_hold")

    async def create_role(
        self,
        session: AsyncSession,
        name: str,
        permissions: Iterable[str],
        *,
        description: str = "",
        granter: Principal | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Define a new role from registered permissions. A non-admin may only put permissions
        they hold themselves into it."""
        q = self.q
        await self.sync_roles(session)
        if not _ROLE_NAME.fullmatch(name) or name in _RESERVED_ROLE_NAMES:
            raise AuthError("invalid_role_name", status=422)
        if q.registry.has_role(name):
            raise Conflict("role_exists")
        try:
            perms = q.registry.validate_permissions(permissions)
        except RegistryError as exc:
            raise AuthError("invalid_permission", status=422, scope=str(exc)[:100]) from exc
        await self._check_may_hold(session, granter, perms)
        session.add(
            CustomRole(
                name=name,
                description=description.strip()[:300],
                permissions=perms,
                created_at=q.clock(),
            )
        )
        q.audit.write(
            session,
            Events.ROLE_DEFINED,
            actor=actor,
            ctx=ctx,
            target_type="role",
            target_id=name,
            details={"permissions": perms, "action": "created"},
        )
        try:
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise Conflict("role_exists") from exc
        await self.load_custom_roles(session)
        await q.invalidation.announce(ROLES)

    async def update_role(
        self,
        session: AsyncSession,
        name: str,
        *,
        permissions: Iterable[str] | None = None,
        description: str | None = None,
        granter: Principal | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        q = self.q
        await self.sync_roles(session)
        if q.registry.is_builtin(name):
            raise Forbidden("builtin_role")
        row = await session.get(CustomRole, name, with_for_update=True)
        if row is None:
            raise NotFound("role_not_found")
        if permissions is not None:
            try:
                perms = q.registry.validate_permissions(permissions)
            except RegistryError as exc:
                raise AuthError("invalid_permission", status=422, scope=str(exc)[:100]) from exc
            await self._check_may_hold(
                session, granter, set(perms) ^ set(row.permissions)
            )  # adding and stripping both
            row.permissions = perms
        if description is not None:
            row.description = description.strip()[:300]
        q.audit.write(
            session,
            Events.ROLE_DEFINED,
            actor=actor,
            ctx=ctx,
            target_type="role",
            target_id=name,
            details={"permissions": row.permissions, "action": "updated"},
        )
        await session.commit()
        await self.load_custom_roles(session)  # holders are affected on their next request
        await q.invalidation.announce(ROLES)

    async def delete_role(
        self,
        session: AsyncSession,
        name: str,
        *,
        force: bool = False,
        granter: Principal | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> int:
        """Delete a custom role. With people still holding it this needs `force`, which also removes
        those assignments. Returns how many assignments were removed."""
        q = self.q
        await self.sync_roles(session)
        if q.registry.is_builtin(name):
            raise Forbidden("builtin_role")
        row = await session.get(CustomRole, name, with_for_update=True)
        if row is None:
            raise NotFound("role_not_found")
        holders = (
            (await session.execute(select(RoleAssignment).where(RoleAssignment.role == name)))
            .scalars()
            .all()
        )
        if holders and not force:
            await session.commit()
            raise Conflict("role_in_use", holders=len(holders))
        affected = [(h.user_id, h.scope_type, h.scope_id) for h in holders]
        if force and holders and granter is not None:
            # stripping a role from people at every scope is revoking it there: the caller must
            # hold what the role gives at each of those scopes
            for scope_type, scope_id in {(a[1], a[2]) for a in affected}:
                if not await self._may_grant(
                    session, granter, name, Scope(scope_type, scope_id), ()
                ):
                    await session.commit()
                    raise Forbidden("cannot_grant_more_than_you_hold")
        await session.execute(delete(RoleAssignment).where(RoleAssignment.role == name))
        await session.delete(row)
        q.audit.write(
            session,
            Events.ROLE_DELETED,
            actor=actor,
            ctx=ctx,
            target_type="role",
            target_id=name,
            details={"assignments_removed": len(affected)},
        )
        await session.commit()
        await self.load_custom_roles(session)
        await q.invalidation.announce(ROLES)
        for user_id, scope_type, scope_id in affected:
            await q.events.emit(
                events.ROLE_CHANGED,
                user_id=user_id,
                role=name,
                scope_type=scope_type,
                scope_id=scope_id,
                action="removed",
            )
        return len(affected)

    # ---- reading ----

    async def roles_in(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        scope: Scope = INSTANCE,
        parents: Sequence[Scope] = (),
    ) -> set[str]:
        """The roles a user holds that apply at `scope` (their own, a parent's, or instance-wide)."""
        await self.sync_roles(session)
        wanted = _pairs(scope, parents)
        rows = await session.execute(
            select(RoleAssignment.role, RoleAssignment.scope_type, RoleAssignment.scope_id).where(
                RoleAssignment.user_id == user_id
            )
        )
        roles = {role for role, st, sid in rows.all() if (st, sid) in wanted}
        apps = [sid for st, sid in wanted if st == "project"]
        if apps:
            flagged = await session.execute(
                select(ProjectMember.client_id).where(
                    ProjectMember.user_id == user_id,
                    ProjectMember.client_id.in_(apps),
                    ProjectMember.is_admin.is_(True),
                )
            )
            if flagged.first() is not None:
                roles.add(APP_ADMIN_ROLE)
        return roles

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
        await self.sync_roles(session)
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
        await self.sync_roles(session)  # a role cut made by another process shows up within 10 s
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

    async def can_many(
        self,
        session: AsyncSession,
        principal: Principal,
        permission: str,
        scopes: Sequence[Scope],
    ) -> dict[Scope, bool]:
        """`can` for a person at several scopes with one query (a list screen). Scopes have no
        parents here; instance-wide roles count, as in `can`."""
        if not self.q.registry.is_known(permission):
            raise RegistryError(f"unknown permission {permission!r}")
        if principal.kind == "token":
            return {s: await self.can(session, principal, permission, s) for s in scopes}
        if principal.restricted:
            return dict.fromkeys(scopes, False)
        if principal.is_admin:
            return dict.fromkeys(scopes, True)
        await self.sync_roles(session)
        rows = await session.execute(
            select(RoleAssignment.role, RoleAssignment.scope_type, RoleAssignment.scope_id).where(
                RoleAssignment.user_id == principal.user_id
            )
        )
        held: dict[tuple[str, str], set[str]] = {}
        for role, st, sid in rows.all():
            held.setdefault((st, sid), set()).add(role)
        everywhere = held.get((INSTANCE.type, INSTANCE.id), set())
        apps = [s.id for s in scopes if s.type == "project"]
        if apps:
            flagged = await session.execute(
                select(ProjectMember.client_id).where(
                    ProjectMember.user_id == principal.user_id,
                    ProjectMember.client_id.in_(apps),
                    ProjectMember.is_admin.is_(True),
                )
            )
            for (client_id,) in flagged.all():
                held.setdefault(("project", client_id), set()).add(APP_ADMIN_ROLE)
        return {
            s: self.q.registry.role_grants(everywhere | held.get((s.type, s.id), set()), permission)
            for s in scopes
        }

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
        limit: int | None = None,
        offset: int = 0,
    ) -> list[RoleAssignment]:
        stmt = select(RoleAssignment).order_by(
            RoleAssignment.scope_type, RoleAssignment.scope_id, RoleAssignment.role
        )
        if limit is not None:
            stmt = stmt.limit(limit).offset(offset)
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
        """No privilege escalation: you can only hand out a role whose permissions you hold. An API
        token also holds only what its scopes allow, whatever its owner may do (an admin's narrow
        token cannot hand out an owner or wildcard role)."""
        if granter.kind == "token":
            scopes = granter.scopes or frozenset()
            if not all(matches(scopes, p) for p in self.q.registry.role_patterns(role)):
                return False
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
        if scope.type == "project":
            # an app keeps its own roles; QAuth only knows who administers it
            raise AuthError("roles_are_not_kept_for_apps", status=422)
        await self.sync_roles(session)
        if not q.registry.has_role(role):
            raise AuthError("unknown_role", status=422)
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if user.realm_id != INSTANCE_REALM_ID:
            raise NotFound("user_not_found")  # instance roles are for the instance's own people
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
