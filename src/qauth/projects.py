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
from dataclasses import dataclass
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
    RoleAssignment,
    User,
)
from .passwords import PasswordPolicy
from .principal import Principal

if TYPE_CHECKING:
    from .app import Qauth

MFA_CHOICES = ("inherit", "required", "off")
SSO_CHOICES = ("inherit", "selected", "none")
EMAIL_CHOICES = ("inherit", "own", "off")
ACCESS_CHOICES = ("members", "everyone")
PASSWORD_MIN_LENGTH_RANGE = (8, 200)
PASSWORD_MAX_AGE_RANGE = (1, 3650)
PASSWORD_HISTORY_MAX = 24


@dataclass(frozen=True)
class PasswordRules:
    """What applies to one person's password: the instance rules with every project's demands
    added (the strictest wins), plus how long it may live and how many old ones are refused."""

    policy: PasswordPolicy
    max_age_days: int | None
    history: int

    def as_dict(self) -> dict[str, Any]:
        p = self.policy
        return {
            "min_length": p.min_length,
            "capital": p.require_capital,
            "number": p.require_number,
            "symbol": p.require_symbol,
            "common": p.block_common,
            "max_age_days": self.max_age_days,
            "history": self.history,
        }


def _password_choice(raw: Any) -> dict[str, Any]:
    """One project's password choices. Missing, off or zero means it has no opinion."""
    p = raw if isinstance(raw, dict) else {}

    def number(key: str, low: int, high: int) -> int | None:
        value = p.get(key)
        ok = isinstance(value, int) and not isinstance(value, bool) and low <= value <= high
        return value if ok else None

    return {
        "min_length": number("min_length", *PASSWORD_MIN_LENGTH_RANGE),
        "capital": p.get("capital") is True,
        "number": p.get("number") is True,
        "symbol": p.get("symbol") is True,
        "common": p.get("common") is True,
        "max_age_days": number("max_age_days", *PASSWORD_MAX_AGE_RANGE),
        "history": number("history", 1, PASSWORD_HISTORY_MAX) or 0,
    }
DEFAULTS_KEY = "app_defaults"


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
            "password": _password_choice(p.get("password")),
        }

    def _with_choice(self, ask: dict[str, Any]) -> dict[str, Any]:
        """The instance rules with one project's choices added (what that project alone asks for)."""
        cfg = self.q.config
        max_age = cfg.password_max_age_days
        if ask["max_age_days"] is not None:
            max_age = ask["max_age_days"] if max_age is None else min(max_age, ask["max_age_days"])
        return PasswordRules(
            policy=self.q.policy.tightened(
                min_length=ask["min_length"],
                capital=ask["capital"],
                number=ask["number"],
                symbol=ask["symbol"],
                common=ask["common"],
            ),
            max_age_days=max_age,
            history=max(cfg.password_history, ask["history"]),
        ).as_dict()

    async def password_rules(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID | None = None,
        client_id: str | None = None,
    ) -> PasswordRules:
        """The rules for a password: the instance's plus the demands of every enabled project the
        person belongs to, of every project that lets everyone in, and of `client_id` (the project
        a sign-up or an invitation is for). A project can only tighten them, so the strictest wins."""
        cfg = self.q.config
        policy = self.q.policy
        max_age, history = cfg.password_max_age_days, cfg.password_history
        mine: set[str] = set()
        if user_id is not None:
            mine = set(
                (
                    await session.execute(
                        select(ProjectMember.client_id).where(ProjectMember.user_id == user_id)
                    )
                ).scalars()
            )
        clients = (
            (await session.execute(select(OidcClient).where(OidcClient.enabled.is_(True))))
            .scalars()
            .all()
        )
        for client in clients:
            normal = self.normalized(client.policy)
            if not (
                client.client_id in mine
                or client.client_id == client_id
                or normal["access"] == "everyone"
            ):
                continue
            ask = normal["password"]
            policy = policy.tightened(
                min_length=ask["min_length"],
                capital=ask["capital"],
                number=ask["number"],
                symbol=ask["symbol"],
                common=ask["common"],
            )
            if ask["max_age_days"] is not None:
                max_age = ask["max_age_days"] if max_age is None else min(max_age, ask["max_age_days"])
            history = max(history, ask["history"])
        return PasswordRules(policy=policy, max_age_days=max_age, history=history)

    async def email_mode(self, session: AsyncSession, client_id: str) -> str:
        client = await self.q.oidc._client(session, client_id)
        return "inherit" if client is None else self.normalized(client.policy)["email"]

    async def view(self, session: AsyncSession, client_id: str) -> dict[str, Any]:
        """What the project chose and what actually applies to it now."""
        from .email import project_key

        client = await self._client(session, client_id)
        policy = self.normalized(client.policy)
        defaults = await self.defaults(session)
        live = {p["slug"] for p in await self.q.sso.public_providers(session)}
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
                for x in await self.q.sso.public_providers(session)
            ],
            "roles": self.q.registry.roles(),
            "sso": policy["sso"],
            "sso_effective": sorted(live if allowed is None else live & allowed),
            "email": policy["email"],
            "password": policy["password"],
            "password_instance": self._with_choice(_password_choice(None)),
            "password_effective": self._with_choice(policy["password"]),
            "email_settings": await self.q.email.public_settings(session, project_key(client_id)),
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
        policy = self.normalized(client.policy)
        if access is not None:
            if access not in ACCESS_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            policy["access"] = access
        if mfa is not None:
            if mfa not in MFA_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            policy["mfa"] = mfa
        if sso_mode is not None:
            if sso_mode not in SSO_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            policy["sso"]["mode"] = sso_mode
        if sso_providers is not None:
            known = {p.slug for p in await self.q.sso.list_providers(session)}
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
            # a value that is out of range is refused, never quietly dropped
            clean = _password_choice(password)
            for key in ("min_length", "max_age_days"):
                if password.get(key) is not None and clean[key] is None:
                    raise AuthError("invalid_project_policy", status=422, reason=key)
            if password.get("history") not in (None, 0) and clean["history"] == 0:
                raise AuthError("invalid_project_policy", status=422, reason="history")
            policy["password"] = clean
        client.policy = policy  # a new dict, so the JSON column notices the change
        self.q.audit.write(
            session,
            Events.PROJECT_POLICY,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client.client_id,
            details={"name": client.name, **policy},
        )
        await session.commit()
        return await self.view(session, client_id)

    # ---- what applies when someone signs in to a project ----

    async def mfa_required(self, session: AsyncSession, client: OidcClient) -> bool:
        choice = self.normalized(client.policy)["mfa"]
        if choice == "inherit":
            return (await self.defaults(session))["mfa"] == "required"
        return choice == "required"

    async def allowed_providers(self, session: AsyncSession, client: OidcClient) -> set[str] | None:
        """None: every provider that is on. Otherwise the slugs this project accepts."""
        sso = self.normalized(client.policy)["sso"]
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
        projects whose second step this session passed)."""
        if self.normalized(client.policy)["access"] == "members" and not await self.is_member(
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
        await self._client(session, client_id)
        if await session.get(User, user_id) is None:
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
        instance administrators) also lists the ones they do not belong to."""
        clients = (
            (await session.execute(select(OidcClient).order_by(OidcClient.name))).scalars().all()
        )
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
            policy = self.normalized(c.policy)
            if policy["access"] == "members" and c.client_id not in member_of and not include_all:
                continue
            out.append(
                {
                    "client_id": c.client_id,
                    "name": c.name,
                    "member": c.client_id in member_of,
                    "two_step_required": await self.mfa_required(session, c),
                    "two_step": bool(mfa.get(c.client_id)),
                }
            )
        return out
