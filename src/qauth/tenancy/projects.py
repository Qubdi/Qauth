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
gives no access to another, and an administrator flag is kept per project. The
second step for a project is the person's own authenticator app *for that project* (`project_mfa`),
with its own secret and QR code.

The instance-wide default for `mfa` is `required` or `off` (`app_defaults`), and is `off` until an
administrator changes it. Nothing here touches the administration console of qauth itself.
"""

from __future__ import annotations

import time
import uuid
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..authz import APP_ADMIN_ROLE, Scope
from ..config import RequestContext
from ..errors import AuthError, Forbidden
from ..invalidation import ORIGINS
from ..models import (
    INSTANCE_REALM_ID,
    InstanceSetting,
    OidcClient,
    ProjectMember,
    ProjectMfa,
    Realm,
    User,
)
from ..principal import Principal

if TYPE_CHECKING:
    from ..app import Qauth

MFA_CHOICES = ("inherit", "required", "off")
SSO_CHOICES = ("inherit", "selected", "none")
EMAIL_CHOICES = ("inherit", "own", "off")
ACCESS_CHOICES = ("members", "everyone")
DEFAULTS_KEY = "app_defaults"
POOL_POLICY = "pool_policy:"  # InstanceSetting key prefix: the choices of one group


MAIL_LINK_KINDS = ("verify", "reset", "invite", "email_change")


class ProjectService:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self._origins_cache: tuple[float, frozenset[str]] | None = None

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

    # ---- which websites may call the API from a browser (CORS) ----

    ORIGINS_CACHE_SECONDS = 10.0  # a change shows within this long, in every process

    @staticmethod
    def clean_origin(value: str) -> str:
        """`https://app.example.com[:port]`: scheme and host, nothing more. `http` only for localhost."""
        value = value.strip().rstrip("/")
        parts = urlsplit(value)
        local = parts.hostname in {"localhost", "127.0.0.1", "::1"}
        if (
            not parts.hostname
            or parts.path
            or parts.query
            or parts.fragment
            or parts.username
            or "*" in value
            or not (parts.scheme == "https" or (parts.scheme == "http" and local))
        ):
            raise AuthError("invalid_origin", status=422)
        return f"{parts.scheme}://{parts.netloc}".lower()

    async def set_origins(
        self,
        session: AsyncSession,
        client_id: str,
        origins: list[str],
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> list[str]:
        """The websites whose pages may call the API from a browser for this app (CORS). Replaces
        the list. Only the exact origins given: no wildcard, and no cookies are ever allowed
        across origins, so the app keeps its tokens itself."""
        client = await self._client(session, client_id)
        if len(origins) > 20:
            raise AuthError("invalid_origin", status=422, reason="at most 20")
        clean = sorted({self.clean_origin(o) for o in origins if o.strip()})
        client.allowed_origins = clean
        self._origins_cache = None
        self.q.audit.write(
            session,
            Events.PROJECT_POLICY,
            actor=actor,
            ctx=ctx,
            realm_id=client.realm_id,
            target_type="oidc_client",
            target_id=client_id,
            details={"name": client.name, "allowed_origins": clean},
        )
        await session.commit()
        await self.q.invalidation.announce(ORIGINS)  # after the commit: others read the new list
        return clean

    def forget_origins(self) -> None:
        self._origins_cache = None

    async def allowed_origins(self, session: AsyncSession) -> frozenset[str]:
        """Every origin some enabled app allows. Kept for a few seconds, so a browser's request does
        not cost a query."""
        now = time.monotonic()
        cached = self._origins_cache
        if cached is not None and now - cached[0] < self.ORIGINS_CACHE_SECONDS:
            return cached[1]
        rows = (
            await session.execute(
                select(OidcClient.allowed_origins).where(OidcClient.enabled.is_(True))
            )
        ).scalars()
        found = frozenset(o for origins in rows for o in (origins or []))
        self._origins_cache = (now, found)
        return found

    async def origins_of(self, session: AsyncSession, client_id: str) -> frozenset[str]:
        """The origins this one app lists (SEC-155): empty for an unknown or disabled app."""
        row = (
            await session.execute(
                select(OidcClient.allowed_origins).where(
                    OidcClient.client_id == client_id, OidcClient.enabled.is_(True)
                )
            )
        ).scalar_one_or_none()
        return frozenset(row or [])

    # ---- where the links in the mail lead ----

    @staticmethod
    def _origin(uri: str) -> str:
        parts = urlsplit(uri)
        return f"{parts.scheme}://{parts.netloc}".lower()

    async def set_mail_links(
        self,
        session: AsyncSession,
        client_id: str,
        links: dict[str, str | None],
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, str]:
        """Say where an app's mail links go, so an app with its own sign-in screens is not sent to
        QAuth's. Each template (`https://app.example.com/verify?token={token}`) holds `{token}`
        once and stays on an address the app already registered (a redirect address's origin), so a
        link in QAuth's mail cannot lead somewhere the app did not choose. Replaces the whole set:
        a kind left out or empty goes back to QAuth's own page."""
        client = await self._client(session, client_id)
        allowed = {
            self._origin(u)
            for u in [*(client.redirect_uris or []), *(client.post_logout_redirect_uris or [])]
        }
        clean: dict[str, str] = {}
        for kind, template in links.items():
            if kind not in MAIL_LINK_KINDS:
                raise AuthError("invalid_mail_link", status=422, reason="unknown kind")
            if not template:
                continue
            template = template.strip()
            if template.count("{token}") != 1 or len(template) > 500:
                raise AuthError("invalid_mail_link", status=422, reason="needs {token} once")
            parts = urlsplit(template.replace("{token}", "x"))
            if (
                parts.username
                or not parts.hostname
                or parts.fragment
                or not (
                    parts.scheme == "https"
                    or (parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1"})
                )
            ):
                raise AuthError("invalid_mail_link", status=422, reason="needs an https address")
            if self._origin(template.replace("{token}", "x")) not in allowed:
                raise AuthError("invalid_mail_link", status=422, reason="not an address of the app")
            clean[kind] = template
        client.mail_links = clean
        self.q.audit.write(
            session,
            Events.PROJECT_POLICY,
            actor=actor,
            ctx=ctx,
            realm_id=client.realm_id,
            target_type="oidc_client",
            target_id=client_id,
            details={"name": client.name, "mail_links": sorted(clean)},
        )
        await session.commit()
        return dict(clean)

    async def mail_link(
        self,
        session: AsyncSession,
        kind: str,
        token: str,
        *,
        client_id: str | None = None,
        realm_id: uuid.UUID | None = None,
    ) -> str | None:
        """The link into an app's own screens for a mail of this kind, or None for QAuth's page.
        With `client_id` that app's; else the oldest app of the pool that has one."""
        stmt = select(OidcClient)
        if client_id is not None:
            stmt = stmt.where(OidcClient.client_id == client_id)
        elif realm_id is not None and realm_id != INSTANCE_REALM_ID:
            stmt = stmt.where(OidcClient.realm_id == realm_id)
        else:
            return None
        for client in (
            await session.execute(stmt.order_by(OidcClient.created_at, OidcClient.client_id))
        ).scalars():
            if realm_id is not None and client.realm_id != realm_id:
                continue
            template = (client.mail_links or {}).get(kind)
            if template and client.enabled:
                return template.replace("{token}", token)
        return None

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
        from ..email import project_key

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
            "post_logout_redirect_uris": list(client.post_logout_redirect_uris or []),
            "mail_links": dict(client.mail_links or {}),
            "allowed_origins": list(client.allowed_origins or []),
            "scopes": list(client.scopes or []),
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
            "extra": await self._extras(session, client),  # this app only, on top of its group
            "group_asks_mfa": await self.group_mfa_required(session, client),
            "group_asks_members_only": policy["access"] == "members",
            "providers": [
                {"slug": x["slug"], "label": x["label"]}
                for x in await self.q.sso.public_providers(session, client.realm_id)
            ],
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
        extra_mfa: bool | None = None,
        extra_members_only: bool | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        client = await self._client(session, client_id)
        in_group = await self._in_group(session, client)
        if (extra_mfa is not None or extra_members_only is not None) and not in_group:
            # an app with its own people already has its own choices
            raise AuthError("invalid_project_policy", status=422, reason="only for apps in a group")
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
        extras = self.extras_of(client)
        if extra_mfa is not None:
            extras["mfa"] = extra_mfa
        if extra_members_only is not None:
            extras["members_only"] = extra_members_only
        if in_group and (extra_mfa is not None or extra_members_only is not None):
            # this app only: stored on the app, never in the group's own choices
            client.policy = {**(client.policy or {}), "extra": extras}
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
            details={"name": client.name, **policy, **({"extra": extras} if in_group else {})},
        )
        await session.commit()
        return await self.view(session, client_id)

    # ---- what applies when someone signs in to a project ----

    @staticmethod
    def extras_of(client: OidcClient) -> dict[str, bool]:
        """What one app of a group asks for on top of its group: it may raise the group's choices,
        never lower them. Kept on the app, apart from the group's own choices, so the group's other
        apps are unaffected. (An app with its own people has no extras: its choices are its own.)"""
        extra = (client.policy or {}).get("extra") or {}
        return {"mfa": bool(extra.get("mfa")), "members_only": bool(extra.get("members_only"))}

    async def _extras(self, session: AsyncSession, client: OidcClient) -> dict[str, bool]:
        if not await self._in_group(session, client):
            return {"mfa": False, "members_only": False}
        return self.extras_of(client)

    async def group_mfa_required(self, session: AsyncSession, client: OidcClient) -> bool:
        """Whether two-step is required by the app's own choice (a standalone app) or its group's,
        leaving out what this one app asks for on top."""
        choice = (await self.policy_of(session, client))["mfa"]
        if choice == "inherit":
            return (await self.defaults(session))["mfa"] == "required"
        return choice == "required"

    async def mfa_required(self, session: AsyncSession, client: OidcClient) -> bool:
        """Required if the group (or the app itself, when it has its own people) asks for it, or
        this app asks for it for itself."""
        return (
            await self.group_mfa_required(session, client)
            or (await self._extras(session, client))["mfa"]
        )

    async def members_only(self, session: AsyncSession, client: OidcClient) -> bool:
        """Only people added to the app may open it: the choice of its pool says so, or this app
        asks for it for itself."""
        if (await self.policy_of(session, client))["access"] == "members":
            return True
        return (await self._extras(session, client))["members_only"]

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
        if await self.members_only(session, client) and not await self.is_member(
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
        administrator: bool | None = None,
        granter: Principal | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        commit: bool = True,
    ) -> bool:
        """Give a person access to the project. `administrator` also sets (True) or clears (False)
        their flag as an administrator of it; None leaves it as it is. Returns False if they
        already belonged. Nobody makes an administrator who is not one themselves."""
        client = await self._client(session, client_id)
        person = await session.get(User, user_id)
        # people of another pool cannot be added: they are not here, as far as this app can tell
        if person is None or person.realm_id != client.realm_id:
            raise AuthError("not_found", status=404)
        member = await session.get(ProjectMember, (user_id, client_id), with_for_update=True)
        if (
            administrator
            and granter is not None
            and not await self.q.rbac.may_grant(
                session, granter, APP_ADMIN_ROLE, Scope("project", client_id)
            )
        ):
            raise Forbidden("cannot_grant_more_than_you_hold")
        added = member is None
        if member is None:
            # SRV-369: two requests adding the same person must not collide on the primary key;
            # the one that loses finds the row the other made and treats the person as a member
            insert = pg_insert if session.get_bind().dialect.name == "postgresql" else sqlite_insert
            inserted = await session.execute(
                insert(ProjectMember)
                .values(
                    user_id=user_id,
                    client_id=client_id,
                    is_admin=False,
                    created_at=self.q.clock(),
                    added_by=uuid.UUID(actor.id) if actor.id else None,
                )
                .on_conflict_do_nothing()
            )
            member = await session.get(
                ProjectMember, (user_id, client_id), with_for_update=True, populate_existing=True
            )
            added = bool(inserted.rowcount)  # type: ignore[attr-defined]
            if member is None:  # the other request rolled back after all
                raise AuthError("conflict", status=409)
        changed = administrator is not None and member.is_admin != administrator
        if administrator is not None:
            member.is_admin = administrator
            if administrator:
                self.q.accounts.start_mfa_grace(person, APP_ADMIN_ROLE)
        if added or changed:
            await session.flush()
            self.q.audit.write(
                session,
                Events.PROJECT_MEMBER,
                actor=actor,
                ctx=ctx,
                target_type="oidc_client",
                target_id=client_id,
                details={
                    "action": "added" if added else "updated",
                    "user_id": str(user_id),
                    "administrator": member.is_admin,
                },
            )
        if (
            added
            and await self._in_group(session, client)
            and await self.members_only(session, client)
        ):
            # PRIV-010: an app only its members may open was not told about this person when they
            # were created; now that they belong, it is
            await self.q.app_events.enqueue(
                session,
                person,
                "user.created",
                only_client=client_id,
                email=person.email,
                **({"name": person.display_name} if person.display_name else {}),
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
        """Take the person out of the project: their access, their administrator flag and their
        authenticator for it all go. Their account and other projects are untouched."""
        member = await session.get(ProjectMember, (user_id, client_id))
        mfa = await session.execute(
            delete(ProjectMfa).where(
                ProjectMfa.user_id == user_id, ProjectMfa.client_id == client_id
            )
        )
        if member is None and not mfa.rowcount:  # type: ignore[attr-defined]
            await session.commit()
            return False
        was_admin = bool(member is not None and member.is_admin)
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
                "administrator": was_admin,
                "mfa_removed": bool(mfa.rowcount),  # type: ignore[attr-defined]
            },
        )
        await session.commit()
        return member is not None

    async def members(
        self, session: AsyncSession, client_id: str, *, limit: int = 500, offset: int = 0
    ) -> list[dict[str, Any]]:
        """One page of the project's people, by email."""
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
        mfa = {
            m.user_id: m.enabled
            for m in (
                await session.execute(
                    select(ProjectMfa).where(
                        ProjectMfa.client_id == client_id,
                        ProjectMfa.user_id.in_([u.id for _, u in rows]),
                    )
                )
            ).scalars()
        }
        return [
            {
                "user_id": str(u.id),
                "email": u.email,
                "display_name": u.display_name,
                "status": u.status,
                "administrator": m.is_admin,
                "two_step": bool(mfa.get(u.id)),
                "since": m.created_at.isoformat(),
                "member": True,
            }
            for m, u in rows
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
        mine = {
            m.client_id: m
            for m in (
                await session.execute(select(ProjectMember).where(ProjectMember.user_id == user_id))
            ).scalars()
        }
        member_of = set(mine)
        mfa = {
            m.client_id: m.enabled
            for m in (
                await session.execute(select(ProjectMfa).where(ProjectMfa.user_id == user_id))
            ).scalars()
        }
        groups = set(
            (
                await session.execute(
                    select(Realm.id).where(
                        Realm.kind == "group", Realm.id.in_({c.realm_id for c in clients})
                    )
                )
            ).scalars()
        )
        # DB-042: one query for the groups' policy rows and one for the instance default, then the
        # same rules as `members_only` and `mfa_required` are applied in memory per app
        policies: dict[uuid.UUID, dict[str, Any] | None] = {}
        if groups:
            keys = {f"{POOL_POLICY}{g}": g for g in groups}
            found = (
                await session.execute(
                    select(InstanceSetting).where(InstanceSetting.key.in_(list(keys)))
                )
            ).scalars()
            policies = {keys[row.key]: row.value for row in found}
        default_mfa = (await self.defaults(session))["mfa"]
        out = []
        for c in clients:
            in_group = c.realm_id in groups
            policy = self.normalized(policies.get(c.realm_id) if in_group else c.policy)
            extras = self.extras_of(c) if in_group else {"mfa": False, "members_only": False}
            members_only = policy["access"] == "members" or extras["members_only"]
            if members_only and c.client_id not in member_of and not include_all:
                continue
            choice = policy["mfa"]
            required = (default_mfa == "required") if choice == "inherit" else choice == "required"
            out.append(
                {
                    "client_id": c.client_id,
                    "name": c.name,
                    "member": c.client_id in member_of,
                    "administrator": c.client_id in mine and mine[c.client_id].is_admin,
                    "in_group": in_group,
                    "same_pool": c.realm_id
                    == realm_id,  # false: QAuth's administrator, setting it up
                    "two_step_required": required or extras["mfa"],
                    "two_step": bool(mfa.get(c.client_id)),
                }
            )
        return out
