# SPDX-License-Identifier: Apache-2.0
"""Per-project choices.

A *project* is an application registered to sign people in here (an OIDC client). Two-step
verification, single sign-on and email are never forced on a project: each one either follows the
instance setting ("inherit", the default) or is decided for that project alone.

    mfa    inherit | required | off      is a second step demanded before this project is let in?
    sso    inherit | selected | none     which single sign-on providers may sign people in to it
    email  inherit | own | off           the instance mailer, the project's own SMTP, or no email

The instance-wide default for `mfa` is `required` or `off` (`app_defaults`), and is `off` until an
administrator changes it. Nothing here touches the administration console of qauth itself.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sqlalchemy.ext.asyncio import AsyncSession

from .assurance import AAL2
from .audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from .config import RequestContext
from .errors import AuthError
from .models import InstanceSetting, OidcClient, User

if TYPE_CHECKING:
    from .app import Qauth

MFA_CHOICES = ("inherit", "required", "off")
SSO_CHOICES = ("inherit", "selected", "none")
EMAIL_CHOICES = ("inherit", "own", "off")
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
            "mfa": p.get("mfa") if p.get("mfa") in MFA_CHOICES else "inherit",
            "sso": {
                "mode": sso.get("mode") if sso.get("mode") in SSO_CHOICES else "inherit",
                "providers": [str(x) for x in sso.get("providers", [])],
            },
            "email": p.get("email") if p.get("email") in EMAIL_CHOICES else "inherit",
        }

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
            "mfa": policy["mfa"],
            "mfa_required": await self.mfa_required(session, client),
            "mfa_default": defaults["mfa"],
            "sso": policy["sso"],
            "sso_effective": sorted(live if allowed is None else live & allowed),
            "email": policy["email"],
            "email_settings": await self.q.email.public_settings(session, project_key(client_id)),
        }

    async def update(
        self,
        session: AsyncSession,
        client_id: str,
        *,
        mfa: str | None = None,
        sso_mode: str | None = None,
        sso_providers: list[str] | None = None,
        email: str | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        client = await self._client(session, client_id)
        policy = self.normalized(client.policy)
        if mfa is not None:
            if mfa not in MFA_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            policy["mfa"] = mfa
        if sso_mode is not None:
            if sso_mode not in SSO_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            policy["sso"]["mode"] = sso_mode
        if sso_providers is not None:
            policy["sso"]["providers"] = sorted(set(sso_providers))
        if policy["sso"]["mode"] == "selected" and not policy["sso"]["providers"]:
            raise AuthError("invalid_project_policy", status=422, reason="choose a provider")
        if email is not None:
            if email not in EMAIL_CHOICES:
                raise AuthError("invalid_project_policy", status=422)
            if email == "own" and not await self.q.email.enabled_own(session, client_id):
                raise AuthError("smtp_not_tested", status=409)
            policy["email"] = email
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
        self, session: AsyncSession, client: OidcClient, user: User, auth_method: str, aal: int = 1
    ) -> str | None:
        """Why this person may not be let into the project right now, or None. When two-step
        verification is required, the session must have *proved* two factors (assurance level 2),
        not merely belong to someone who has them set up."""
        if await self.mfa_required(session, client):
            if not user.mfa_enabled:
                return "two_step_required"
            if aal < AAL2:
                return "aal2_required"
        if auth_method.startswith("sso:"):
            allowed = await self.allowed_providers(session, client)
            if allowed is not None and auth_method[4:] not in allowed:
                return "sign_in_method_not_allowed"
        return None
