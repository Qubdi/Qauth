# SPDX-License-Identifier: Apache-2.0
"""SCIM 2.0 provisioning (RFC 7643, 7644): a company directory keeps one pool of people in step.

A directory (Entra ID, Okta, Google Workspace and the like) is given a key for one pool: QAuth's
own people, a group, or an app's own pool. With it the directory creates people, changes their
name, turns them off and on (`active`) and removes them. QAuth's own administrators are never
touched this way, so a directory can neither lock them out nor make one.

Only the `User` resource is offered. A person is found by their email (`userName`).
"""

from __future__ import annotations

import hmac
import re
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError, Conflict, NotFound
from ..identity.accounts import canonical_email, normalize_email
from ..models import INSTANCE_REALM_ID, ProjectMember, Realm, RoleAssignment, ScimToken, User
from ..tokens import hash_token, new_opaque_token

if TYPE_CHECKING:
    from ..app import Qauth

SCHEMA_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCHEMA_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
SCHEMA_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
TOKEN_PREFIX = "qs_"
MAX_TOKENS = 5  # live keys for one pool
MAX_PAGE = 100
_FILTER = re.compile(r'^\s*(userName|emails\.value|id)\s+eq\s+"([^"]*)"\s*$', re.IGNORECASE)


class ScimError(Exception):
    """An error in the SCIM shape (RFC 7644 section 3.12)."""

    def __init__(self, status: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type

    def body(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schemas": [SCHEMA_ERROR],
            "status": str(self.status),
            "detail": self.detail,
        }
        if self.scim_type:
            out["scimType"] = self.scim_type
        return out


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() == "true"  # some directories send "True" / "False"
    return bool(value)


def _name_of(body: dict[str, Any]) -> str | None:
    """The display name a directory sent, or None when it sent none."""
    if "displayName" in body:
        return str(body["displayName"] or "")
    name = body.get("name")
    if isinstance(name, dict):
        if name.get("formatted"):
            return str(name["formatted"])
        parts = [str(name.get(k) or "") for k in ("givenName", "familyName")]
        if any(parts) or "givenName" in name or "familyName" in name:
            return " ".join(p for p in parts if p)
    return None


def _email_of(body: dict[str, Any]) -> str:
    user_name = str(body.get("userName") or "")
    if "@" in user_name:
        return user_name
    emails = body.get("emails")
    if isinstance(emails, list):
        ordered = sorted(
            (e for e in emails if isinstance(e, dict) and e.get("value")),
            key=lambda e: not e.get("primary"),
        )
        if ordered:
            return str(ordered[0]["value"])
    return user_name


class Scim:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- the directory's keys ----

    async def tokens(self, session: AsyncSession, realm_id: uuid.UUID) -> list[ScimToken]:
        stmt = (
            select(ScimToken)
            .where(ScimToken.realm_id == realm_id, ScimToken.revoked_at.is_(None))
            .order_by(ScimToken.created_at.desc(), ScimToken.id)
        )
        return list((await session.execute(stmt)).scalars().all())

    async def create_token(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        name: str,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> tuple[ScimToken, str]:
        """A new key, shown once. A pool has a few at a time, so one can be rotated in."""
        name = name.replace("\x00", "").strip()
        if not 1 <= len(name) <= 120:
            raise AuthError("invalid_name", status=422)
        if realm_id != INSTANCE_REALM_ID and await session.get(Realm, realm_id) is None:
            raise NotFound("not_found")
        if len(await self.tokens(session, realm_id)) >= MAX_TOKENS:
            raise AuthError("too_many_scim_tokens", status=422)
        secret = TOKEN_PREFIX + new_opaque_token()
        row = ScimToken(
            realm_id=realm_id,
            name=name,
            token_hash=hash_token(secret),
            created_by=uuid.UUID(actor.id) if actor.id else None,
            created_at=self.q.clock(),
        )
        session.add(row)
        await session.flush()
        self.q.audit.write(
            session,
            Events.SCIM_TOKEN_CREATED,
            actor=actor,
            ctx=ctx,
            target_type="scim_token",
            target_id=str(row.id),
            realm_id=realm_id,
            details={"name": name},
        )
        await session.commit()
        return row, secret

    async def revoke_token(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        token_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        row = await session.get(ScimToken, token_id)
        if row is None or row.realm_id != realm_id:
            raise NotFound("not_found")
        if row.revoked_at is None:
            row.revoked_at = self.q.clock()
            self.q.audit.write(
                session,
                Events.SCIM_TOKEN_REVOKED,
                actor=actor,
                ctx=ctx,
                target_type="scim_token",
                target_id=str(row.id),
                realm_id=realm_id,
                details={"name": row.name},
            )
        await session.commit()

    async def authenticate(
        self, session: AsyncSession, value: str, *, ctx: RequestContext = NO_CONTEXT
    ) -> ScimToken:
        """The key behind a bearer value, or ScimError 401. Wrong guesses are throttled per address."""
        q, cfg = self.q, self.q.config
        now = q.clock()
        key = "scim:" + q.keyed.hash(ctx.ip_key)
        # SEC-435: the lock throttles failures only; a valid key still works from a locked address.
        locked = await q.stores.throttle.check(session, key, now) is not None
        row = None
        if value.startswith(TOKEN_PREFIX):
            row = (
                await session.execute(
                    select(ScimToken).where(ScimToken.token_hash == hash_token(value))
                )
            ).scalar_one_or_none()
        if (
            row is not None
            and row.realm_id != INSTANCE_REALM_ID
            and await session.get(Realm, row.realm_id) is None
        ):
            row = None  # the key of a pool that is gone (DB-031)
        stored = row.token_hash if row is not None else hash_token("y")
        if not (
            hmac.compare_digest(hash_token(value), stored)
            and row is not None
            and row.revoked_at is None
        ):
            if locked:
                raise ScimError(429, "Too many attempts.")
            await q.stores.throttle.fail(
                session,
                key,
                limit=cfg.login_attempts,
                window=cfg.login_window,
                lockout=cfg.lockout_seconds,
                now=now,
            )
            await session.commit()
            raise ScimError(401, "Invalid or missing bearer token.")
        if row.last_used_at is None or now - row.last_used_at > timedelta(minutes=1):
            row.last_used_at = now
            await session.commit()
        return row

    # ---- the people ----

    @staticmethod
    def resource(user: User, base: str) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schemas": [SCHEMA_USER],
            "id": str(user.id),
            "userName": user.email,
            "active": user.status == "active",
            "emails": [{"value": user.email, "primary": True}],
            "meta": {
                "resourceType": "User",
                "created": user.created_at.isoformat(),
                "location": f"{base}/Users/{user.id}",
            },
        }
        if user.display_name:
            out["displayName"] = user.display_name
            out["name"] = {"formatted": user.display_name}
        return out

    async def _user(self, session: AsyncSession, realm_id: uuid.UUID, user_id: str) -> User:
        try:
            uid = uuid.UUID(user_id)
        except ValueError:
            raise ScimError(404, "User not found.") from None
        user = await session.get(User, uid)
        if user is None or user.realm_id != realm_id:  # another pool's people are not here
            raise ScimError(404, "User not found.")
        return user

    @staticmethod
    async def _protect(session: AsyncSession, user: User) -> None:
        """SEC-172: provisioning never changes someone who administers: a QAuth administrator, a
        person holding a role, or the administrator of an app."""
        if user.is_admin:
            raise ScimError(403, "A QAuth administrator cannot be changed by provisioning.")
        holds_role = (
            await session.execute(
                select(RoleAssignment.id).where(RoleAssignment.user_id == user.id).limit(1)
            )
        ).first()
        runs_app = (
            await session.execute(
                select(ProjectMember.user_id)
                .where(ProjectMember.user_id == user.id, ProjectMember.is_admin.is_(True))
                .limit(1)
            )
        ).first()
        if holds_role is not None or runs_app is not None:
            raise ScimError(
                403,
                "A person who holds a role or administers an app cannot be changed by provisioning.",
            )

    async def list_users(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        *,
        filter: str | None,
        start: int,
        count: int,
    ) -> tuple[list[User], int]:
        stmt = select(User).where(User.realm_id == realm_id)
        if filter:
            m = _FILTER.match(filter)
            if m is None:
                raise ScimError(
                    400, 'Only `userName eq "..."` filters are supported.', "invalidFilter"
                )
            attr, value = m.group(1).lower(), m.group(2)
            if attr == "id":
                try:
                    stmt = stmt.where(User.id == uuid.UUID(value))
                except ValueError:
                    return [], 0
            else:
                stmt = stmt.where(User.email == canonical_email(value))
        total = (
            await session.execute(select(func.count()).select_from(stmt.subquery()))
        ).scalar_one()
        count = max(0, min(count, MAX_PAGE))
        rows = (
            (
                await session.execute(
                    stmt.order_by(User.email, User.id).limit(count).offset(max(start, 1) - 1)
                )
            )
            .scalars()
            .all()
        )
        return list(rows), total

    async def get_user(self, session: AsyncSession, token: ScimToken, user_id: str) -> User:
        return await self._user(session, token.realm_id, user_id)

    def _actor(self, token: ScimToken) -> Actor:
        realm = "" if token.realm_id == INSTANCE_REALM_ID else str(token.realm_id)
        return Actor("scim", str(token.id), "", realm_id=realm)

    async def create_user(
        self, session: AsyncSession, token: ScimToken, body: dict[str, Any], ctx: RequestContext
    ) -> User:
        try:
            email = normalize_email(_email_of(body))
        except AuthError:
            raise ScimError(400, "userName must be an email address.", "invalidValue") from None
        if await self.q.accounts.get_by_email(session, email, token.realm_id) is not None:
            raise ScimError(409, "A person with this userName already exists.", "uniqueness")
        try:
            user = await self.q.accounts.create_user(
                session,
                email=email,
                password=None,  # they sign in through single sign-on, or set a password by email
                display_name=_name_of(body) or "",
                is_admin=False,
                send_verification=False,
                realm_id=token.realm_id,
                actor=self._actor(token),
                ctx=ctx,
                # SRV-089: created disabled in the same transaction, never active-then-disabled
                disabled="active" in body and not _truthy(body["active"]),
                disabled_by_directory=True,  # SEC-173: the directory may switch it on again
            )
        except Conflict:
            raise ScimError(
                409, "A person with this userName already exists.", "uniqueness"
            ) from None
        return user

    async def _apply(
        self,
        session: AsyncSession,
        token: ScimToken,
        user: User,
        *,
        name: str | None,
        active: bool | None,
        email: str | None,
        ctx: RequestContext,
    ) -> User:
        accounts, actor = self.q.accounts, self._actor(token)
        if email is not None and canonical_email(email) != user.email:
            raise ScimError(400, "userName cannot be changed.", "mutability")
        if name is not None and name != user.display_name:
            await accounts.update_profile(session, user.id, display_name=name, actor=actor, ctx=ctx)
        if active is not None and active != (user.status == "active"):
            if active:
                # an account an administrator disabled stays disabled: the directory only undoes
                # what the directory did (SEC-173). The answer shows the account as it is.
                if user.disabled_by_directory:
                    await accounts.enable_user(session, user.id, actor=actor, ctx=ctx)
            else:
                await accounts.disable_user(
                    session, user.id, actor=actor, ctx=ctx, by_directory=True
                )
        return await accounts.get(session, user.id)

    async def replace_user(
        self,
        session: AsyncSession,
        token: ScimToken,
        user_id: str,
        body: dict[str, Any],
        ctx: RequestContext,
    ) -> User:
        user = await self._user(session, token.realm_id, user_id)
        await self._protect(session, user)
        active = (
            _truthy(body["active"]) if "active" in body else True
        )  # PUT replaces: absent means on
        email = _email_of(body)
        return await self._apply(
            session,
            token,
            user,
            name=_name_of(body) or "",
            active=active,
            email=email or None,
            ctx=ctx,
        )

    async def patch_user(
        self,
        session: AsyncSession,
        token: ScimToken,
        user_id: str,
        body: dict[str, Any],
        ctx: RequestContext,
    ) -> User:
        user = await self._user(session, token.realm_id, user_id)
        await self._protect(session, user)
        ops = body.get("Operations")
        if not isinstance(ops, list) or not ops:
            raise ScimError(400, "Operations is required.", "invalidSyntax")
        changes: dict[str, Any] = {}
        for op in ops:
            if not isinstance(op, dict):
                raise ScimError(400, "Each operation must be an object.", "invalidSyntax")
            verb = str(op.get("op", "")).lower()
            if verb not in ("add", "replace", "remove"):
                raise ScimError(400, "op must be add, replace or remove.", "invalidSyntax")
            path, value = op.get("path"), op.get("value")
            if path in (None, ""):  # {"op": "replace", "value": {"active": false}}
                if not isinstance(value, dict):
                    raise ScimError(
                        400, "A value object is required without a path.", "invalidSyntax"
                    )
                changes.update(value)
                continue
            path = str(path)
            if verb == "remove":
                if path in (
                    "displayName",
                    "name",
                    "name.formatted",
                    "name.givenName",
                    "name.familyName",
                ):
                    changes["displayName"] = ""
                continue  # removing anything else changes nothing here
            if "." in path and path.split(".", 1)[0] == "name":
                if not isinstance(changes.get("name"), dict):
                    changes["name"] = {}
                changes["name"][path.split(".", 1)[1]] = value
            else:
                changes[path] = value
        part = changes.get("name")
        if (
            isinstance(part, dict)
            and "displayName" not in changes
            and not part.get("formatted")
            and not ("givenName" in part and "familyName" in part)
        ):
            # one part changed (familyName only): keep the other part of the stored name
            given, _, family = user.display_name.partition(" ")
            part = {"givenName": given, "familyName": family, **part}
            changes["name"] = part
        name = _name_of(changes)
        active = _truthy(changes["active"]) if "active" in changes else None
        email = _email_of(changes) if ("userName" in changes or "emails" in changes) else None
        return await self._apply(
            session, token, user, name=name, active=active, email=email or None, ctx=ctx
        )

    async def delete_user(
        self, session: AsyncSession, token: ScimToken, user_id: str, ctx: RequestContext
    ) -> None:
        user = await self._user(session, token.realm_id, user_id)
        await self._protect(session, user)
        await self.q.privacy.delete_user(session, user.id, actor=self._actor(token), ctx=ctx)
