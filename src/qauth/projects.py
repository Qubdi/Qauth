# SPDX-License-Identifier: Apache-2.0
"""Per-project choices.

A *project* is an application registered to sign people in here (an OIDC client). Two-step
verification, single sign-on and email are never forced on a project: each one either follows the
instance setting ("inherit", the default) or is decided for that project alone.

    access members | everyone           who may open it: only its members (the default), or every person
                                        on the instance
    mfa    inherit | required | off      is a second step demanded before this project is let in?
    sso    inherit | selected | none     which single sign-on providers may sign people in to it
    email  inherit | own | off           the instance mailer, the project's own SMTP, or no email

A person belongs to a project only when they were added (or invited to it). Belonging to one project
gives no access to another, and roles are given per project (scope `project`/<client_id>). The
second step for a project is the person's own authenticator app *for that project* (`project_mfa`),
with its own secret and QR code.

The instance-wide default for `mfa` is `required` or `off` (`app_defaults`), and is `off` until an
administrator changes it. Nothing here touches the administration console of qauth itself.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import events
from .audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from .authz import Scope
from .config import RequestContext
from .errors import AuthError
from .models import (
    InstanceSetting,
    OidcClient,
    ProjectMember,
    ProjectMfa,
    Realm,
    RoleAssignment,
    User,
)
from .principal import Principal

if TYPE_CHECKING:
    from .app import Qauth

MFA_CHOICES = ("inherit", "required", "off")
SSO_CHOICES = ("inherit", "selected", "none")
EMAIL_CHOICES = ("inherit", "own", "off")
ACCESS_CHOICES = ("members", "everyone")
DEFAULTS_KEY = "app_defaults"
POOL_POLICY = "pool_policy:"  # InstanceSetting key prefix: the choices of one group


class ProjectService:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- instance defaults ----

    async def defaults(self, session: AsyncSession) -> dict[str, str]:
        row = await session.get(InstanceSetting, DEFAULTS_KEY)
        value = dict(row.value) if row is not None else {}
        return {"mfa": value.get("mfa", "off")}

    async def set_defaults(
        self,
        session: AsyncSession,
        *,
        mfa: str,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, str]:
        if mfa not in ("required", "off"):
            raise AuthError("invalid_project_policy", status=422)
        row = await session.get(InstanceSetting, DEFAULTS_KEY)
        if row is None:
            session.add(InstanceSetting(key=DEFAULTS_KEY, value={"mfa": mfa}))
        else:
            row.value = {**row.value, "mfa": mfa}
        self.q.audit.write(
            session,
            Events.PROJECT_POLICY,
            actor=actor,
            ctx=ctx,
            target_type="app_defaults",
            details={"mfa": mfa},
        )
        await session.commit()
        return {"mfa": mfa}

    # ---- one project ----

    async def _client(self, session: AsyncSession, client_id: str) -> OidcClient:
        client = await self.q.oidc._client(session, client_id)
        if client is None:
            raise AuthError("not_found", status=404)
        return client

    async def exists(self, session: AsyncSession, client_id: str) -> bool:
        return await self.q.oidc._client(session, client_id) is not None

    @staticmethod
    def normalized(policy: dict[str, Any] | None) -> dict[str, Any]:
        p = policy or {}
        sso = p.get("sso") or {}
        return {
            "access": p.get("access") if p.get("access") in ACCESS_CHOICES else "members",
            "mfa": p.get("mfa") if p.get("mfa") in MFA_CHOICES else "inherit",
            "sso": {
                "mode": sso.get("mode") if sso.get("mode") in SSO_CHOICES else "inherit",
                "providers": [str(x) for x in sso.get("providers", [])],
            },
            "email": p.get("email") if p.get("email") in EMAIL_CHOICES else "inherit",
        }

    async def policy_of(self, session: AsyncSession, client: OidcClient) -> dict[str, Any]:
        """The choices that apply to an app. Like the password rules they belong to the pool: an
        app in a group follows the group's, and only an app with its own people has its own."""
        if await self._in_group(session, client):
            row = await session.get(InstanceSetting, f"{POOL_POLICY}{client.realm_id}")
            return self.normalized(row.value if row is not None else None)
        return self.normalized(client.policy)

    async def email_key(self, session: AsyncSession, client_id: str) -> str:
        """Where the SMTP settings that apply to an app live: its group's, or its own."""
        from .email import project_key

        client = await self.q.oidc._client(session, client_id)
        if client is not None and await self._in_group(session, client):
            return f"email:pool:{client.realm_id}"
        return project_key(client_id)

    async def email_mode(self, session: AsyncSession, client_id: str) -> str:
        client = await self.q.oidc._client(session, client_id)
        return "inherit" if client is None else (await self.policy_of(session, client))["email"]

    async def view(self, session: AsyncSession, client_id: str) -> dict[str, Any]:
        """What the project chose and what actually applies to it now."""
        client = await self._client(session, client_id)
        policy = await self.policy_of(session, client)
        defaults = await self.defaults(session)
        live = {p["slug"] for p in await self.q.sso.public_providers(session, client.realm_id)}
        allowed = await self.allowed_providers(session, client)
        return {
            "client_id": client.client_id,
            "name": client.name,
            "redirect_uris": list(client.redirect_uris or []),
            "public": client.secret_hash is None,
            "enabled": client.enabled,
            "access": policy["access"],
            "members": (
                await session.execute(
                    select(func.count())
                    .select_from(ProjectMember)
                    .where(ProjectMember.client_id == client_id)
                )
            ).scalar_one(),
            "mfa": policy["mfa"],
            "mfa_required": await self.mfa_required(session, client),
            "mfa_default": defaults["mfa"],
            "providers": [
                {"slug": x["slug"], "label": x["label"]}
                for x in await self.q.sso.public_providers(session, client.realm_id)
            ],
            "roles": self.q.registry.roles(),
            "sso": policy["sso"],
            "sso_effective": sorted(live if allowed is None else live & allowed),
            "email": policy["email"],
            "realm": await self.q.realms.describe(session, client.realm_id),
            "password": (await self.q.realms.password_rules(session, client.realm_id)).as_dict(),
            "password_instance": (await self.q.realms.instance_rules(session)).as_dict(),
            "email_settings": await self.q.email.public_settings(
                session, await self.email_key(session, client_id)
            ),
            "policy_scope": "group" if await self._in_group(session, client) else "app",
            "lifecycle_uri": client.lifecycle_uri,
            "events": await self.q.app_events.stats(session, client_id),
        }

    async def update(
        self,
        session: AsyncSession,
        client_id: str,
        *,
        access: str | None = None,
        mfa: str | None = None,
        sso_mode: str | None = None,
        sso_providers: list[str] | None = None,
        email: str | None = None,
        password: dict[str, Any] | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        client = await self._client(session, client_id)
        in_group = await self._in_group(session, client)
        policy = await self.policy_of(session, client)
        if access is not None:
            if access not in ACCESS_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            policy["access"] = access
        if mfa is not None:
            if mfa not in MFA_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            policy["mfa"] = mfa
        if (sso_mode is not None or sso_providers is not None) and in_group:
            # like the password rules, single sign-on belongs to the group, not to one of its apps
            raise AuthError("invalid_project_policy", status=422, reason="set for the group")
        if sso_mode is not None:
            if sso_mode not in SSO_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            policy["sso"]["mode"] = sso_mode
        if sso_providers is not None:
            known = {p.slug for p in await self.q.sso.list_providers(session, client.realm_id)}
            if not set(sso_providers) <= known:
                raise AuthError("invalid_project_policy", status=422, reason="unknown provider")
            policy["sso"]["providers"] = sorted(set(sso_providers))
        if policy["sso"]["mode"] == "selected" and not policy["sso"]["providers"]:
            raise AuthError("invalid_project_policy", status=422, reason="choose a provider")
        if email is not None:
            if email not in EMAIL_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            if email == "own" and not await self.q.email.enabled_own(session, client_id):
                raise AuthError("smtp_not_tested", status=409)
            policy["email"] = email
        if password is not None:
            # the rules belong to the app's pool: they apply to everyone in it (a whole group)
            await self.q.realms.set_password_rules(
                session, client.realm_id, password, actor=actor, ctx=ctx
            )
            client = await self._client(session, client_id)
        if in_group:  # shared by every app of the group
            key = f"{POOL_POLICY}{client.realm_id}"
            row = await session.get(InstanceSetting, key)
            if row is None:
                session.add(InstanceSetting(key=key, value=policy))
            else:
                row.value = policy
        else:
            client.policy = policy  # a new dict, so the JSON column notices the change
        self.q.audit.write(
            session,
            Events.PROJECT_POLICY,
            actor=actor,
            ctx=ctx,
            realm_id=client.realm_id,
            target_type="oidc_client",
            target_id=client.client_id,
            details={"name": client.name, **policy},
        )
        await session.commit()
        return await self.view(session, client_id)

    # ---- what applies when someone signs in to a project ----

    async def mfa_required(self, session: AsyncSession, client: OidcClient) -> bool:
        choice = (await self.policy_of(session, client))["mfa"]
        if choice == "inherit":
            return (await self.defaults(session))["mfa"] == "required"
        return choice == "required"

    async def _in_group(self, session: AsyncSession, client: OidcClient) -> bool:
        realm = await session.get(Realm, client.realm_id)
        return realm is not None and realm.kind == "group"

    async def allowed_providers(self, session: AsyncSession, client: OidcClient) -> set[str] | None:
        """None: every provider that is on. Otherwise the slugs this project accepts. An app in a
        group has no choice of its own: the group's providers apply to all of its apps."""
        if await self._in_group(session, client):
            return None
        sso = (await self.policy_of(session, client))["sso"]
        if sso["mode"] == "none":
            return set()
        if sso["mode"] == "selected":
            return set(sso["providers"])
        return None

    async def check_sign_in(
        self,
        session: AsyncSession,
        client: OidcClient,
        user: User,
        auth_method: str,
        proofs: Any = (),
    ) -> str | None:
        """Why this person may not be let into the project right now, or None.

        `not_a_member`: the project is members-only and they were never added.
        `two_step_required`: the project demands two-step and they have no authenticator for it.
        `aal2_required`: they have one but this session has not used it yet (`proofs` lists the
        projects whose second step this session passed).
        Someone from another pool is never let in, whatever the project's access setting says."""
        if user.realm_id != client.realm_id:
            return "not_a_member"
        if (await self.policy_of(session, client))["access"] == "members" and not await self.is_member(
            session, user.id, client.client_id
        ):
            return "not_a_member"
        if await self.mfa_required(session, client):
            mfa = await session.get(ProjectMfa, (user.id, client.client_id))
            if mfa is None or not mfa.enabled:
                return "two_step_required"
            if client.client_id not in (proofs or ()):
                return "aal2_required"
        if auth_method.startswith("sso:"):
            allowed = await self.allowed_providers(session, client)
            if allowed is not None and auth_method[4:] not in allowed:
                return "sign_in_method_not_allowed"
        return None

    # ---- who belongs to a project ----

    async def is_member(self, session: AsyncSession, user_id: uuid.UUID, client_id: str) -> bool:
        return await session.get(ProjectMember, (user_id, client_id)) is not None

    async def add_member(
        self,
        session: AsyncSession,
        client_id: str,
        user_id: uuid.UUID,
        *,
        role: str | None = None,
        granter: Principal | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        commit: bool = True,
    ) -> bool:
        """Give a person access to the project, optionally with a role that applies in it only.
        Returns False if they already belonged."""
        client = await self._client(session, client_id)
        person = await session.get(User, user_id)
        # people of another pool cannot be added: they are not here, as far as this app can tell
        if person is None or person.realm_id != client.realm_id:
            raise AuthError("not_found", status=404)
        added = not await self.is_member(session, user_id, client_id)
        if added:
            session.add(
                ProjectMember(
                    user_id=user_id,
                    client_id=client_id,
                    created_at=self.q.clock(),
                    added_by=uuid.UUID(actor.id) if actor.id else None,
                )
            )
            await session.flush()
        if role:
            await self.q.rbac.assign(
                session,
                user_id,
                role,
                Scope("project", client_id),
                granter=granter,  # nobody gives a role that holds more than they do
                actor=actor,
                ctx=ctx,
            )
        if added or role:
            self.q.audit.write(
                session,
                Events.PROJECT_MEMBER,
                actor=actor,
                ctx=ctx,
                target_type="oidc_client",
                target_id=client_id,
                details={"action": "added", "user_id": str(user_id), "role": role},
            )
        if commit:
            await session.commit()
        return added

    async def remove_member(
        self,
        session: AsyncSession,
        client_id: str,
        user_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> bool:
        """Take the person out of the project: their access, their roles in it and their
        authenticator for it all go. Their account and other projects are untouched."""
        member = await session.get(ProjectMember, (user_id, client_id))
        roles = list(
            (
                await session.execute(
                    select(RoleAssignment.role).where(
                        RoleAssignment.user_id == user_id,
                        RoleAssignment.scope_type == "project",
                        RoleAssignment.scope_id == client_id,
                    )
                )
            )
            .scalars()
            .all()
        )
        await session.execute(
            delete(RoleAssignment).where(
                RoleAssignment.user_id == user_id,
                RoleAssignment.scope_type == "project",
                RoleAssignment.scope_id == client_id,
            )
        )
        mfa = await session.execute(
            delete(ProjectMfa).where(
                ProjectMfa.user_id == user_id, ProjectMfa.client_id == client_id
            )
        )
        if member is None and not roles and not mfa.rowcount:  # type: ignore[attr-defined]
            await session.commit()
            return False
        if member is not None:
            await session.delete(member)
        self.q.audit.write(
            session,
            Events.PROJECT_MEMBER,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={
                "action": "removed",
                "user_id": str(user_id),
                "roles": roles,
                "mfa_removed": bool(mfa.rowcount),  # type: ignore[attr-defined]
            },
        )
        for role in roles:  # each role that went with the membership is its own audit row
            self.q.audit.write(
                session,
                Events.ROLE_REMOVED,
                actor=actor,
                ctx=ctx,
                target_type="user",
                target_id=str(user_id),
                scope_type="project",
                scope_id=client_id,
                details={"role": role, "via": "member_removed"},
            )
        await session.commit()
        for role in roles:
            await self.q.events.emit(
                events.ROLE_CHANGED,
                user_id=user_id,
                role=role,
                scope_type="project",
                scope_id=client_id,
                action="removed",
            )
        return member is not None

    async def members(
        self, session: AsyncSession, client_id: str, *, limit: int = 500, offset: int = 0
    ) -> list[dict[str, Any]]:
        """One page of the project's people, by email. People who hold a role here without being
        members are added to the first page."""
        await self._client(session, client_id)
        rows = (
            await session.execute(
                select(ProjectMember, User)
                .join(User, User.id == ProjectMember.user_id)
                .where(ProjectMember.client_id == client_id)
                .order_by(User.email, User.id)
                .limit(limit)
                .offset(offset)
            )
        ).all()
        roles: dict[uuid.UUID, list[str]] = {}
        for a in await self.q.rbac.list_assignments(session, scope=Scope("project", client_id)):
            roles.setdefault(a.user_id, []).append(a.role)
        page_ids = [u.id for _, u in rows] + list(roles)
        mfa = {
            m.user_id: m.enabled
            for m in (
                await session.execute(
                    select(ProjectMfa).where(
                        ProjectMfa.client_id == client_id, ProjectMfa.user_id.in_(page_ids)
                    )
                )
            ).scalars()
        }
        listed_members = {u.id for _, u in rows}
        people = [(u, m.created_at.isoformat()) for m, u in rows]
        listed = {u.id for u, _ in people}
        if offset == 0 and roles.keys() - listed:  # someone who holds a role here without being a member
            extra = await session.execute(select(User).where(User.id.in_(roles.keys() - listed)))
            people += [(u, "") for u in extra.scalars()]
            people.sort(key=lambda item: item[0].email)
        return [
            {
                "user_id": str(u.id),
                "email": u.email,
                "display_name": u.display_name,
                "status": u.status,
                "roles": roles.get(u.id, []),
                "two_step": bool(mfa.get(u.id)),
                "since": since,
                "member": u.id in listed_members,
            }
            for u, since in people
        ]

    async def projects_of(
        self, session: AsyncSession, user_id: uuid.UUID, *, include_all: bool = False
    ) -> list[dict[str, Any]]:
        """The projects a person can open, with what each asks of them. `include_all` (for
        instance administrators) also lists the ones they do not belong to, so they can set them
        up. Everyone else sees only the apps of their own pool."""
        realm_id = (
            await session.execute(select(User.realm_id).where(User.id == user_id))
        ).scalar_one_or_none()
        stmt = select(OidcClient).order_by(OidcClient.name)
        if not include_all:
            stmt = stmt.where(OidcClient.realm_id == realm_id)
        clients = (await session.execute(stmt)).scalars().all()
        member_of = set(
            (
                await session.execute(
                    select(ProjectMember.client_id).where(ProjectMember.user_id == user_id)
                )
            ).scalars()
        )
        mfa = {
            m.client_id: m.enabled
            for m in (
                await session.execute(select(ProjectMfa).where(ProjectMfa.user_id == user_id))
            ).scalars()
        }
        out = []
        for c in clients:
            policy = await self.policy_of(session, c)
            if policy["access"] == "members" and c.client_id not in member_of and not include_all:
                continue
            out.append(
                {
                    "client_id": c.client_id,
                    "name": c.name,
                    "member": c.client_id in member_of,
                    "same_pool": c.realm_id == realm_id,  # false: QAuth's administrator, setting it up
                    "two_step_required": await self.mfa_required(session, c),
                    "two_step": bool(mfa.get(c.client_id)),
                }
            )
        return out
