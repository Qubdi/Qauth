# SPDX-License-Identifier: Apache-2.0
"""User pools (realms). A pool is a group of apps that share their people, or one app's own
people (standalone). Nobody in one pool can be read or used from another: every lookup of a person
names the pool it is in."""

from __future__ import annotations

import re
import secrets
import uuid
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError, Conflict, NotFound
from ..identity.passwords import PasswordPolicy
from ..models import (
    INSTANCE_REALM_ID,
    AuthIdentity,
    InstanceSetting,
    OidcClient,
    PoolDomain,
    Realm,
    ScimToken,
    SigningKey,
    SsoProvider,
    User,
)

if TYPE_CHECKING:
    from ..app import Qauth

GROUP = "group"
STANDALONE = "standalone"
INSTANCE_RULES_KEY = "password_rules"
# InstanceSetting key prefixes that hold one pool's choices, then the pool's id (they go with it)
POOL_SETTING_PREFIXES = ("pool_policy:", "key_rotation:", "signup:", "risk:", "audit_retention:")

MIN_LENGTH_RANGE = (8, 200)
MAX_AGE_RANGE = (1, 3650)
HISTORY_MAX = 24


@dataclass(frozen=True)
class PasswordRules:
    """The rules for one pool's passwords: what a password must contain, how long it may live and
    how many old ones are refused."""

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


def _in_range(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "pool"
    return f"{base}-{secrets.token_hex(3)}"


class RealmService:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- reading ----

    async def get(self, session: AsyncSession, realm_id: uuid.UUID) -> Realm:
        realm = await session.get(Realm, realm_id)
        if realm is None:
            raise NotFound("realm_not_found")
        return realm

    async def of_client(self, session: AsyncSession, client_id: str) -> uuid.UUID | None:
        """The pool an app's people live in, or None when there is no such app."""
        return (
            await session.execute(
                select(OidcClient.realm_id).where(OidcClient.client_id == client_id)
            )
        ).scalar_one_or_none()

    async def any_client(self, session: AsyncSession, realm_id: uuid.UUID) -> str | None:
        """One app of a pool (the oldest), to look up what applies to the pool's mail."""
        return (
            await session.execute(
                select(OidcClient.client_id)
                .where(OidcClient.realm_id == realm_id)
                .order_by(OidcClient.created_at, OidcClient.client_id)
                .limit(1)
            )
        ).scalar_one_or_none()

    async def for_sign_in(self, session: AsyncSession, client_id: str | None) -> uuid.UUID:
        """The pool a sign-in or password reset looks in: the instance's without an app, else that
        app's. An unknown app gets a pool nobody is in, so it answers like a wrong password."""
        if client_id is None:
            return INSTANCE_REALM_ID
        found = await self.of_client(session, client_id)
        return (
            found
            if found is not None
            else uuid.uuid5(uuid.NAMESPACE_URL, f"qauth:no-app:{client_id}")
        )

    async def user_count(self, session: AsyncSession, realm_id: uuid.UUID) -> int:
        """How many people a pool holds. A number only: never names, never emails."""
        return (
            await session.execute(
                select(func.count()).select_from(User).where(User.realm_id == realm_id)
            )
        ).scalar_one()

    async def describe(self, session: AsyncSession, realm_id: uuid.UUID) -> dict[str, object]:
        """One pool with its apps and head count (no people). Reads only that pool (DB-041)."""
        realm = await session.get(Realm, realm_id)
        if realm is None:
            raise NotFound("realm_not_found")
        apps = (
            (
                await session.execute(
                    select(OidcClient)
                    .where(OidcClient.realm_id == realm_id)
                    .order_by(OidcClient.name)
                )
            )
            .scalars()
            .all()
        )
        return await self._item(
            session, realm, list(apps), await self.user_count(session, realm_id)
        )

    async def _item(
        self,
        session: AsyncSession,
        r: Realm,
        apps: list[OidcClient],
        users: int,
        defaults: dict[str, Any] | None = None,
    ) -> dict[str, object]:
        return {
            "id": str(r.id),
            "slug": r.slug,
            "name": r.name,
            "kind": r.kind,
            "users": users,
            "apps": [
                {"client_id": a.client_id, "name": a.name} for a in apps if a.realm_id == r.id
            ],
            "settings": await self._key_settings(session, r, defaults) if r.kind == GROUP else None,
        }

    async def list(self, session: AsyncSession) -> list[dict[str, object]]:
        """Groups and standalone pools with their apps and head count (no people)."""
        realms = (await session.execute(select(Realm).order_by(Realm.name))).scalars().all()
        apps = (await session.execute(select(OidcClient).order_by(OidcClient.name))).scalars().all()
        counts = dict(
            (
                await session.execute(select(User.realm_id, func.count()).group_by(User.realm_id))
            ).all()
        )
        # the instance's defaults are the same for every group: read them once (DB-041)
        defaults = (
            await self.q.projects.defaults(session)
            if any(r.kind == GROUP for r in realms)
            else None
        )
        return [
            await self._item(session, r, list(apps), counts.get(r.id, 0), defaults) for r in realms
        ]

    async def _key_settings(
        self, session: AsyncSession, realm: Realm, defaults: dict[str, Any] | None = None
    ) -> dict[str, object]:
        """A group's key settings, for the badges on the Groups list (no people, no secrets)."""
        q = self.q
        row = await session.get(InstanceSetting, f"pool_policy:{realm.id}")
        mfa = (row.value if row is not None else {}).get("mfa", "inherit")
        if mfa == "inherit":
            mfa = (defaults if defaults is not None else await q.projects.defaults(session))["mfa"]
        return {
            "sso": bool(await q.sso.public_providers(session, realm.id)),
            "sso_only": not await q.sso.password_login_enabled(session, realm.id),
            "sign_up": (await q.signup.pool_settings(session, realm.id))["mode"],
            "two_step": mfa == "required",
        }

    # ---- password rules ----

    def env_rules(self) -> PasswordRules:
        """QAuth's rules as the server settings (`.env`) give them: the defaults."""
        cfg = self.q.config
        return PasswordRules(
            policy=self.q.policy,
            max_age_days=cfg.password_max_age_days,
            history=cfg.password_history,
        )

    async def instance_rules(self, session: AsyncSession) -> PasswordRules:
        """QAuth's own rules, which every new pool starts from: what an administrator saved on the
        settings page, else the server settings."""
        row = await session.get(InstanceSetting, INSTANCE_RULES_KEY)
        return self._rules_over(self.env_rules(), row.value if row is not None else None)

    @staticmethod
    def _rules_over(base: PasswordRules, raw: dict[str, Any] | None) -> PasswordRules:
        """Stored rules over `base`: a missing or invalid key falls back to it."""
        r = raw or {}
        p = base.policy
        policy = replace(
            p,
            min_length=r["min_length"]
            if _in_range(r.get("min_length"), *MIN_LENGTH_RANGE)
            else p.min_length,
            require_capital=r["capital"]
            if isinstance(r.get("capital"), bool)
            else p.require_capital,
            require_number=r["number"] if isinstance(r.get("number"), bool) else p.require_number,
            require_symbol=r["symbol"] if isinstance(r.get("symbol"), bool) else p.require_symbol,
            block_common=r["common"] if isinstance(r.get("common"), bool) else p.block_common,
        )
        age = r.get("max_age_days", base.max_age_days) if "max_age_days" in r else base.max_age_days
        if age is not None and not _in_range(age, *MAX_AGE_RANGE):
            age = base.max_age_days
        hist = r["history"] if _in_range(r.get("history"), 0, HISTORY_MAX) else base.history
        return PasswordRules(policy=policy, max_age_days=age, history=hist)

    async def password_rules(
        self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID
    ) -> PasswordRules:
        """The rules for the people of one pool: QAuth's own for its pool, else the pool's."""
        instance = await self.instance_rules(session)
        if realm_id == INSTANCE_REALM_ID:
            return instance
        realm = await session.get(Realm, realm_id)
        return self._rules_over(instance, realm.password_rules if realm else None)

    async def password_rules_of_client(
        self, session: AsyncSession, client_id: str | None
    ) -> PasswordRules:
        realm_id = await self.of_client(session, client_id) if client_id else None
        return await self.password_rules(session, realm_id or INSTANCE_REALM_ID)

    @staticmethod
    def _clean_rules(rules: dict[str, Any]) -> dict[str, Any]:
        """A whole rule set, checked. A value out of range is refused, never quietly dropped."""
        if not _in_range(rules.get("min_length"), *MIN_LENGTH_RANGE):
            raise AuthError("invalid_password_rules", status=422, reason="min_length")
        for key in ("capital", "number", "symbol", "common"):
            if not isinstance(rules.get(key), bool):
                raise AuthError("invalid_password_rules", status=422, reason=key)
        age = rules.get("max_age_days")
        if age is not None and not _in_range(age, *MAX_AGE_RANGE):
            raise AuthError("invalid_password_rules", status=422, reason="max_age_days")
        if not _in_range(rules.get("history", 0), 0, HISTORY_MAX):
            raise AuthError("invalid_password_rules", status=422, reason="history")
        return {
            "min_length": rules["min_length"],
            "capital": rules["capital"],
            "number": rules["number"],
            "symbol": rules["symbol"],
            "common": rules["common"],
            "max_age_days": age,
            "history": rules.get("history", 0),
        }

    async def set_password_rules(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        rules: dict[str, Any],
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> PasswordRules:
        """Replace a pool's whole rule set. Any rule may be looser or stricter than the instance's."""
        realm = await self.get(session, realm_id)
        clean = self._clean_rules(rules)
        realm.password_rules = clean  # a new dict, so the JSON column notices the change
        self.q.audit.write(
            session,
            Events.REALM_CHANGED,
            actor=actor,
            ctx=ctx,
            target_type="realm",
            target_id=str(realm.id),
            details={"action": "password_rules", **clean},
            realm_id=realm.id,
        )
        await session.commit()
        return self._rules_over(await self.instance_rules(session), clean)

    async def set_instance_rules(
        self,
        session: AsyncSession,
        rules: dict[str, Any],
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> PasswordRules:
        """QAuth's own password rules, set from the settings page. They replace the server settings
        until reset. New pools copy them; pools that exist keep what they have."""
        clean = self._clean_rules(rules)
        row = await session.get(InstanceSetting, INSTANCE_RULES_KEY)
        if row is None:
            session.add(InstanceSetting(key=INSTANCE_RULES_KEY, value=clean))
        else:
            row.value = clean
        self.q.audit.write(
            session,
            Events.REALM_CHANGED,
            actor=actor,
            ctx=ctx,
            target_type="instance",
            details={"action": "instance_password_rules", **clean},
        )
        await session.commit()
        return await self.instance_rules(session)

    async def reset_instance_rules(
        self,
        session: AsyncSession,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> PasswordRules:
        """Back to the server settings (`.env`)."""
        row = await session.get(InstanceSetting, INSTANCE_RULES_KEY)
        if row is not None:
            await session.delete(row)
        self.q.audit.write(
            session,
            Events.REALM_CHANGED,
            actor=actor,
            ctx=ctx,
            target_type="instance",
            details={"action": "instance_password_rules_reset"},
        )
        await session.commit()
        return self.env_rules()

    async def instance_rules_customised(self, session: AsyncSession) -> bool:
        return await session.get(InstanceSetting, INSTANCE_RULES_KEY) is not None

    # ---- creating ----

    async def new_standalone(self, session: AsyncSession, name: str) -> Realm:
        """The own pool of a new app. Not committed: it goes in with the app."""
        realm = Realm(
            id=uuid.uuid4(),
            slug=_slug(name),
            name=name.strip()[:120],
            kind=STANDALONE,
            created_at=self.q.clock(),
            password_rules=(await self.instance_rules(session)).as_dict(),
        )
        session.add(realm)
        return realm

    async def create_group(
        self,
        session: AsyncSession,
        name: str,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> Realm:
        if not name.strip():
            raise AuthError("invalid_realm", status=422)
        realm = Realm(
            id=uuid.uuid4(),
            slug=_slug(name),
            name=name.strip()[:120],
            kind=GROUP,
            created_at=self.q.clock(),
            password_rules=(await self.instance_rules(session)).as_dict(),
        )
        session.add(realm)
        # the defaults for new apps are copied into the new group: changing them later leaves it alone
        session.add(
            InstanceSetting(
                key=f"pool_policy:{realm.id}",
                value=self.q.projects.normalized(
                    {"mfa": (await self.q.projects.defaults(session))["mfa"]}
                ),
            )
        )
        self.q.audit.write(
            session,
            Events.REALM_CHANGED,
            actor=actor,
            ctx=ctx,
            target_type="realm",
            target_id=str(realm.id),
            details={"action": "group_created", "name": realm.name},
        )
        await session.commit()
        return realm

    async def rename(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        name: str,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> Realm:
        realm = await self.get(session, realm_id)
        if not name.strip():
            raise AuthError("invalid_realm", status=422)
        realm.name = name.strip()[:120]
        self.q.audit.write(
            session,
            Events.REALM_CHANGED,
            actor=actor,
            ctx=ctx,
            target_type="realm",
            target_id=str(realm.id),
            details={"action": "renamed", "name": realm.name},
        )
        await session.commit()
        return realm

    # ---- moving and deleting ----

    async def erase_pool_rows(self, session: AsyncSession, realm_id: uuid.UUID) -> None:
        """Remove what hangs off a pool that is going away: its sign-in providers (and the
        identities linked through them), directory keys, verified domains, signing keys and its
        own settings. The people are erased first by the caller. Does not commit (DB-031, DB-321)."""
        providers = select(SsoProvider.id).where(SsoProvider.realm_id == realm_id)
        await session.execute(delete(AuthIdentity).where(AuthIdentity.provider_id.in_(providers)))
        await session.execute(delete(SsoProvider).where(SsoProvider.realm_id == realm_id))
        await session.execute(delete(ScimToken).where(ScimToken.realm_id == realm_id))
        await session.execute(delete(PoolDomain).where(PoolDomain.realm_id == realm_id))
        await session.execute(delete(SigningKey).where(SigningKey.realm_id == realm_id))
        await session.execute(
            delete(InstanceSetting).where(
                InstanceSetting.key.in_([f"{p}{realm_id}" for p in POOL_SETTING_PREFIXES])
            )
        )
        self.q.keys.forget()

    @staticmethod
    async def _lock_realm(session: AsyncSession, realm_id: uuid.UUID) -> None:
        """SRV-093: lock the pool's row before counting its people. A sign-up inserts a user that
        references the row, which waits for this lock, so nobody can join between the count and
        the move or delete (on Postgres; SQLite has one writer anyway)."""
        await session.execute(select(Realm.id).where(Realm.id == realm_id).with_for_update())

    async def move_client(
        self,
        session: AsyncSession,
        client_id: str,
        realm_id: uuid.UUID | None,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> OidcClient:
        """Put an app into a group, or (`None`) give it a pool of its own again. Only while the
        pool it leaves has no people: people never move between pools."""
        client = await self.q.oidc._client(session, client_id, lock=True)
        if client is None:
            raise NotFound("not_found")
        if realm_id == client.realm_id:
            return client
        await self._lock_realm(session, client.realm_id)
        if await self.user_count(session, client.realm_id):
            raise Conflict("realm_has_users")
        old = await self.get(session, client.realm_id)
        if realm_id is None:
            target = await self.new_standalone(session, client.name)
            await session.flush()
        else:
            target = await self.get(session, realm_id)
            if target.kind != GROUP:
                raise AuthError("invalid_realm", status=422)
        client.realm_id = target.id
        await session.flush()
        if old.kind == STANDALONE:  # its own pool is empty and no app uses it any more
            await self.erase_pool_rows(session, old.id)
            await session.delete(old)
        self.q.audit.write(
            session,
            Events.REALM_CHANGED,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client.client_id,
            details={"action": "app_moved", "realm": str(target.id), "kind": target.kind},
        )
        await session.commit()
        return client

    async def delete_group(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        realm = await self.get(session, realm_id)
        if realm.kind != GROUP:
            raise AuthError("invalid_realm", status=422)
        await self._lock_realm(session, realm.id)
        if await self.user_count(session, realm.id):
            raise Conflict("realm_has_users")
        used = (
            await session.execute(
                select(func.count()).select_from(OidcClient).where(OidcClient.realm_id == realm.id)
            )
        ).scalar_one()
        if used:
            raise Conflict("realm_has_apps")
        await self.erase_pool_rows(session, realm.id)
        await session.delete(realm)
        self.q.audit.write(
            session,
            Events.REALM_CHANGED,
            actor=actor,
            ctx=ctx,
            target_type="realm",
            target_id=str(realm_id),
            details={"action": "group_deleted"},
        )
        await session.commit()


__all__ = ["GROUP", "INSTANCE_REALM_ID", "STANDALONE", "RealmService"]
