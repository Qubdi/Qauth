# SPDX-License-Identifier: Apache-2.0
"""Audit log: rows written in the same transaction as the action they record. Rows are only added by
the code, apart from two jobs: account erasure anonymises a person's rows and `purge` deletes old
ones. Both need UPDATE or DELETE on the table. By default they run on the application's own session
(so its database role needs those rights); set `AuditWriter.maintenance_factory` (the server does, from
`QAUTH_MAINTENANCE_DATABASE_URL`) and they run on a separate maintenance role, so the application's
role can be INSERT and SELECT only."""

from __future__ import annotations

import csv
import io
import re
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import String, and_, cast, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .batching import delete_batched
from .config import RequestContext
from .crypto import KeyedHasher
from .models import INSTANCE_REALM_ID, AuditLog


class Events:
    SIGN_IN = "auth.sign_in"
    SIGN_IN_FAILED = "auth.sign_in_failed"
    LOCKOUT = "auth.lockout"
    LOGOUT = "auth.logout"
    SESSION_REVOKED = "session.revoked"
    REFRESH_REUSE = "session.refresh_reuse_detected"
    PASSWORD_CHANGED = "password.changed"
    PASSWORD_RESET_BY_ADMIN = "password.reset_by_admin"
    MFA_ENROLLED = "mfa.enrolled"
    MFA_DISABLED = "mfa.disabled"
    MFA_RESET = "mfa.reset"
    MFA_FAILED = "mfa.failed"
    RECOVERY_CODE_USED = "mfa.recovery_code_used"
    RECOVERY_CODES_REGENERATED = "mfa.recovery_codes_regenerated"
    STEP_UP = "auth.step_up"
    BOOTSTRAP = "user.bootstrap"
    REGISTERED = "user.registered"
    CREATED_BY_ADMIN = "user.created_by_admin"
    DISABLED = "user.disabled"
    USER_DELETED = "user.deleted"
    PASSKEY_ADDED = "mfa.security_key_added"
    PASSKEY_REMOVED = "mfa.security_key_removed"
    PASSKEY_CLONE_SUSPECTED = "mfa.security_key_clone_suspected"
    OIDC_CLIENT = "oidc.client_changed"
    OIDC_TOKEN = "oidc.token_issued"
    OIDC_FAILED = "oidc.token_failed"
    OIDC_REFRESH_REUSE = "oidc.refresh_reuse"
    OIDC_REVOKED = "oidc.token_revoked"
    OIDC_LOGOUT_SENT = "oidc.logout_sent"
    SSO_FAILED = "auth.sso_failed"
    SSO_LINKED = "auth.sso_linked"
    SSO_PROVIDER = "sso.provider_changed"
    PROJECT_POLICY = "project.policy_changed"
    REALM_CHANGED = "realm.changed"
    REALM_FIRST_ADMIN = "realm.first_admin_invited"
    REALM_PASSWORD_RESET = "realm.password_reset"
    SIGNUP_SETTINGS = "signup.settings_changed"
    DOMAIN_VERIFIED = "domain.verified"
    DOMAIN_UNVERIFIED = "domain.unverified"
    PROJECT_MEMBER = "project.member_changed"
    PROJECT_MFA = "project.mfa_changed"
    PASSWORD_LOGIN = "auth.password_login_changed"
    IMPERSONATION_STARTED = "impersonation.started"
    IMPERSONATION_ENDED = "impersonation.ended"
    ENABLED = "user.enabled"
    INVITATION_CREATED = "invitation.created"
    INVITATION_REVOKED = "invitation.revoked"
    INVITATION_REDEEMED = "invitation.redeemed"
    INVITATION_REJECTED = "invitation.rejected"
    API_TOKEN_CREATED = "api_token.created"
    API_TOKEN_REVOKED = "api_token.revoked"
    ROLE_ASSIGNED = "role.assigned"
    ROLE_REMOVED = "role.removed"
    ROLE_DEFINED = "role.defined"
    ROLE_DELETED = "role.deleted"
    SINK_SETTINGS = "audit.sink_settings_changed"
    SINK_TESTED = "audit.sink_tested"
    SSO_TESTED = "sso.provider_tested"
    KEY_ROTATED = "key.rotated"
    SECRET_ROTATED = "secret.rotated"
    KEY_RETIRED = "key.retired"
    AUDIT_RETENTION = "audit.retention_changed"
    KEY_SCHEDULE = "key.schedule_changed"
    ADMIN_CHANGED = "user.admin_changed"
    EMAIL_VERIFIED = "email.verified"
    EMAIL_CHANGED = "email.changed"
    EMAIL_SETTINGS = "email.settings_changed"
    RESET_REQUESTED = "password.reset_requested"
    RESET_LINK_ISSUED = "password.reset_link_issued"
    USER_UPDATED = "user.updated"
    DATA_EXPORTED = "data.exported"
    PASSWORD_BREACHED = "password.found_in_breach"
    RISK_SETTINGS = "risk.settings_changed"
    RISK_CHALLENGE = "auth.risk_challenge"
    SCIM_TOKEN_CREATED = "scim.token_created"
    SCIM_TOKEN_REVOKED = "scim.token_revoked"


_HISTORY_EVENTS = (
    Events.SIGN_IN,
    Events.SIGN_IN_FAILED,
    Events.LOCKOUT,
    Events.LOGOUT,
    Events.SESSION_REVOKED,
    Events.REFRESH_REUSE,
    Events.PASSWORD_CHANGED,
    Events.PASSWORD_RESET_BY_ADMIN,
    Events.MFA_ENROLLED,
    Events.MFA_DISABLED,
    Events.MFA_RESET,
    Events.MFA_FAILED,
    Events.RECOVERY_CODE_USED,
    Events.RECOVERY_CODES_REGENERATED,
    Events.STEP_UP,
)

# The groups a pool's administrators filter their activity by.
CATEGORIES: dict[str, tuple[str, ...]] = {
    "sign_ins": (
        Events.SIGN_IN,
        Events.SIGN_IN_FAILED,
        Events.LOGOUT,
        Events.SSO_FAILED,
        Events.SSO_LINKED,
        Events.OIDC_TOKEN,
        Events.OIDC_FAILED,
    ),
    "lockouts": (
        Events.LOCKOUT,
        Events.REFRESH_REUSE,
        Events.OIDC_REFRESH_REUSE,
        Events.MFA_FAILED,
    ),
    "roles": (
        Events.ROLE_ASSIGNED,
        Events.ROLE_REMOVED,
        Events.ROLE_DEFINED,
        Events.ROLE_DELETED,
        Events.PROJECT_MEMBER,
        Events.ADMIN_CHANGED,
    ),
    "people": (
        Events.REGISTERED,
        Events.CREATED_BY_ADMIN,
        Events.DISABLED,
        Events.ENABLED,
        Events.USER_DELETED,
        Events.USER_UPDATED,
        Events.INVITATION_CREATED,
        Events.INVITATION_REDEEMED,
        Events.INVITATION_REVOKED,
        Events.PASSWORD_CHANGED,
        Events.PASSWORD_RESET_BY_ADMIN,
        Events.PASSWORD_BREACHED,
        Events.REALM_PASSWORD_RESET,
        Events.REALM_FIRST_ADMIN,
        Events.DOMAIN_VERIFIED,
        Events.DOMAIN_UNVERIFIED,
        Events.MFA_ENROLLED,
        Events.MFA_DISABLED,
        Events.MFA_RESET,
    ),
}

_CSV_COLUMNS = (
    "id",
    "occurred_at",
    "event",
    "outcome",
    "product",
    "scope_type",
    "scope_id",
    "actor_type",
    "actor_id",
    "actor_email",
    "target_type",
    "target_id",
    "ip",
    "user_agent",
    "request_id",
    "details",
)


def _csv_safe(value: object) -> str:
    """Stop spreadsheets from running a cell as a formula (CSV injection)."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


class AuditCsv:
    """Builds an audit CSV a page at a time, so an export holds the rendered text and one page of
    rows rather than every row and the text (SRV-070)."""

    def __init__(self) -> None:
        self._out = io.StringIO()
        self._writer = csv.writer(self._out)
        self._writer.writerow(_CSV_COLUMNS)
        self.rows = 0

    def add(self, rows: Sequence[AuditLog], *, room: int | None = None) -> None:
        """Append rows (at most `room` of them)."""
        for r in rows if room is None else rows[:room]:
            self._writer.writerow(
                [
                    _csv_safe(r.occurred_at.isoformat() if c == "occurred_at" else getattr(r, c))
                    for c in _CSV_COLUMNS
                ]
            )
            self.rows += 1

    def text(self) -> str:
        return self._out.getvalue()


def audit_to_csv(rows: list[AuditLog]) -> str:
    builder = AuditCsv()
    builder.add(rows)
    return builder.text()


@dataclass(frozen=True)
class Actor:
    type: str = "system"  # user | token | system
    id: str = ""
    email: str = ""
    impersonator_id: str = ""  # an admin acting as this user: kept in the row's details
    realm_id: str = ""  # the pool the person belongs to ("" is QAuth's own)

    @classmethod
    def of(cls, principal: Any) -> Actor:
        """The person behind a request. While an administrator is impersonating, the row names
        the user acted as and also the administrator."""
        imp = getattr(principal, "impersonator_id", None)
        realm = getattr(principal, "realm_id", None)
        return cls(
            "user",
            str(principal.user_id),
            principal.email,
            str(imp) if imp else "",
            "" if realm in (None, INSTANCE_REALM_ID) else str(realm),
        )


def realm_of(user: Any) -> str:
    """The pool a person belongs to, for an audit actor ("" is QAuth's own)."""
    return "" if user.realm_id == INSTANCE_REALM_ID else str(user.realm_id)


NO_ACTOR = Actor()
NO_CONTEXT = RequestContext()

_SENSITIVE = re.compile(
    r"pass|secret|token|code|hash|authorization|cookie|credential|key|otp|jti|signature|nonce"
    r"|(^|_)sig(_|$)",
    re.IGNORECASE,
)
# keys that match the pattern above by accident: counts and ids, not credentials
_HARMLESS_KEYS = frozenset({"api_tokens_revoked", "passkey"})
# values that are credentials whatever their key is called: a JWT, a bearer header
_SENSITIVE_VALUE = re.compile(r"eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*|bearer\s+\S{8,}", re.IGNORECASE)
_MAX_DETAILS_CHARS = 4000
_MAX_VALUE_CHARS = 300
_MAX_LIST_ITEMS = 20
# events that write a person's id into `details` (see `anonymise`, PRIV-300)
DETAIL_ID_EVENTS = (
    Events.PROJECT_MEMBER,
    Events.PROJECT_MFA,
    Events.API_TOKEN_REVOKED,
    Events.REALM_PASSWORD_RESET,
)
ANONYMISE_SLICE = 500  # audit rows rewritten per query in an erasure
_KEEP_KEYS = ("identifier_hash", "impersonator_id")  # evidence that survives any truncation


def _shrink(value: Any) -> Any:
    """Cut one oversize value down (long text, long lists, deep nesting) instead of the whole row."""
    if isinstance(value, dict):
        return {k: _shrink(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shrink(v) for v in value[:_MAX_LIST_ITEMS]]
    if isinstance(value, str) and len(value) > _MAX_VALUE_CHARS:
        return value[:_MAX_VALUE_CHARS] + "…"
    return value


def redact(value: Any) -> Any:
    """Strip anything that looks like a credential from a `details` payload."""
    if isinstance(value, dict):
        return {
            str(k): "[redacted]"
            if _SENSITIVE.search(str(k)) and str(k) not in _HARMLESS_KEYS
            else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return _SENSITIVE_VALUE.sub("[redacted]", value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _SENSITIVE_VALUE.sub("[redacted]", str(value))


class AuditWriter:
    def __init__(self, product: str, hasher: KeyedHasher, clock: Callable[[], datetime]) -> None:
        self._product = product
        self._hasher = hasher
        self._clock = clock
        # optional `async_sessionmaker` bound to a role that may UPDATE and DELETE audit rows
        self.maintenance_factory: Any = None

    def write(
        self,
        session: AsyncSession,
        event: str,
        *,
        outcome: str = "success",
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
        target_type: str = "",
        target_id: str = "",
        scope_type: str = "",
        scope_id: str = "",
        details: dict[str, Any] | None = None,
        identifier: str | None = None,
        realm_id: uuid.UUID | None = None,
    ) -> AuditLog:
        """Add a row to `session`. The caller commits, so the row lives or dies with the action.
        `identifier` (for example a login email) is stored only as a keyed hash. `realm_id` is the
        pool the event is about; without it, the actor's pool, else QAuth's own. QAuth's
        administrators see only rows of QAuth's own pool."""
        if realm_id is None:
            realm_id = uuid.UUID(actor.realm_id) if actor.realm_id else INSTANCE_REALM_ID
        clean = redact(details or {})
        if actor.impersonator_id:
            clean["impersonator_id"] = actor.impersonator_id
        if identifier is not None:
            clean["identifier_hash"] = self._hasher.hash(identifier)
        if len(str(clean)) > _MAX_DETAILS_CHARS:
            clean = _shrink(clean)
            clean["truncated"] = True
            if len(str(clean)) > _MAX_DETAILS_CHARS:  # still too big: keep only the evidence
                clean = {k: clean[k] for k in _KEEP_KEYS if k in clean} | {"truncated": True}
        row = AuditLog(
            realm_id=realm_id,
            occurred_at=self._clock(),
            event=event[:64],
            outcome=outcome[:16],
            product=self._product[:32],
            scope_type=scope_type[:64],
            scope_id=scope_id[:128],
            actor_type=actor.type[:16],
            actor_id=actor.id[:64],
            actor_email=actor.email[:320],
            target_type=target_type[:32],
            target_id=target_id[:64],
            ip=ctx.ip[:64],
            user_agent=ctx.user_agent[:400],
            request_id=ctx.request_id[:64],
            details=clean,
            identifier_hash=clean.get("identifier_hash"),
        )
        session.add(row)
        return row

    async def query(
        self,
        session: AsyncSession,
        *,
        event: str | None = None,
        events: tuple[str, ...] | None = None,
        outcome: str | None = None,
        actor_id: str | None = None,
        target_id: str | None = None,
        scope_type: str | None = None,
        scope_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        project: str | None = None,
        before_id: int | None = None,
        limit: int = 100,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
    ) -> list[AuditLog]:
        """Rows of one pool (QAuth's own by default). Newest first. Page with `before_id` (the smallest id of the previous page). `project`
        (a client_id of an app in that pool) adds what QAuth's administrators did for that app,
        which is recorded in their own pool; the pool's own rows are all included."""
        in_pool = AuditLog.realm_id == realm_id
        if project is not None:  # what QAuth's administrators did for this app is visible to it
            in_pool = or_(
                in_pool,
                and_(
                    AuditLog.target_id == project,
                    AuditLog.event.in_((Events.REALM_FIRST_ADMIN, Events.REALM_PASSWORD_RESET)),
                ),
            )
        stmt = (
            select(AuditLog)
            .where(in_pool)
            .order_by(AuditLog.id.desc())
            .limit(max(1, min(limit, 1000)))
        )
        for column, value in (
            (AuditLog.event, event),
            (AuditLog.outcome, outcome),
            (AuditLog.actor_id, actor_id),
            (AuditLog.target_id, target_id),
            (AuditLog.scope_type, scope_type),
            (AuditLog.scope_id, scope_id),
        ):
            if value is not None:
                stmt = stmt.where(column == value)
        if project is not None:  # another app's own role rows are not this app's to read
            stmt = stmt.where(or_(AuditLog.scope_type != "project", AuditLog.scope_id == project))
        if events is not None:
            stmt = stmt.where(AuditLog.event.in_(events))
        if since is not None:
            stmt = stmt.where(AuditLog.occurred_at >= since)
        if until is not None:
            stmt = stmt.where(AuditLog.occurred_at < until)
        if before_id is not None:
            stmt = stmt.where(AuditLog.id < before_id)
        return list((await session.execute(stmt)).scalars().all())

    async def history_for_user(
        self,
        session: AsyncSession,
        user_id: uuid.UUID | str,
        *,
        before_id: int | None = None,
        limit: int = 50,
    ) -> list[AuditLog]:
        """Security-relevant events about one person: their sign-ins (successful and failed),
        password and MFA changes, and sessions ended. Newest first."""
        uid = str(user_id)
        stmt = (
            select(AuditLog)
            .where(
                or_(AuditLog.actor_id == uid, AuditLog.target_id == uid),
                AuditLog.event.in_(_HISTORY_EVENTS),
            )
            .order_by(AuditLog.id.desc())
            .limit(max(1, min(limit, 200)))
        )
        if before_id is not None:
            stmt = stmt.where(AuditLog.id < before_id)
        rows = (await session.execute(stmt)).scalars().all()
        # a session id is the target of session events; keep only this person's own actions
        return [r for r in rows if r.target_type != "session" or r.actor_id == uid]

    async def purge(self, session: AsyncSession, retention_days: int) -> int:
        """Delete every row older than the retention period (the same for all pools; see
        `AuditRetention.purge` for the per-pool housekeeping)."""
        cutoff = self._clock() - timedelta(days=retention_days)
        return await self.purge_where(session, AuditLog.occurred_at < cutoff)

    async def purge_where(self, session: AsyncSession, *where: Any) -> int:
        """Delete the audit rows matching `where`. It needs DELETE on the table, so with a
        `maintenance_factory` it runs on that session instead of `session`."""
        if self.maintenance_factory is not None:
            async with self.maintenance_factory() as maintenance:
                return await delete_batched(maintenance, AuditLog, AuditLog.id, *where)
        return await delete_batched(session, AuditLog, AuditLog.id, *where)

    async def anonymise(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        pseudonym: str,
        identifier_hash: str | list[str],
        *,
        commit_slices: bool = False,
    ) -> None:
        """Account erasure: swap a person's id for the pseudonym, blank their address and
        browser, and drop the failed-sign-in identifier hash of their email. Needs UPDATE, and is
        safe to run twice. The rows are found by indexed columns and rewritten a slice of
        `ANONYMISE_SLICE` at a time (DB-030, DB-052). Does not commit, unless `commit_slices`
        (for a session that does nothing else: each slice is then its own short transaction,
        so a person with a very long history holds no long lock)."""
        wanted = [identifier_hash] if isinstance(identifier_hash, str) else identifier_hash
        last_id = 0
        while wanted:
            rows = (
                (
                    await session.execute(
                        select(AuditLog)
                        .where(AuditLog.id > last_id, AuditLog.identifier_hash.in_(wanted))
                        .order_by(AuditLog.id)
                        .limit(ANONYMISE_SLICE)
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                row.details = {k: v for k, v in row.details.items() if k != "identifier_hash"}
                row.identifier_hash = None
            if len(rows) < ANONYMISE_SLICE:
                break
            await session.flush()
            if commit_slices:
                await session.commit()
            last_id = rows[-1].id
            for row in rows:  # written: do not keep the slice in memory
                session.expunge(row)
        uid = str(user_id)
        for column, values in (
            (
                AuditLog.actor_id,
                {"actor_id": pseudonym, "actor_email": "", "ip": "", "user_agent": ""},
            ),
            (AuditLog.target_id, {"target_id": pseudonym}),
        ):
            while True:  # the matched rows stop matching once rewritten, so this ends
                ids = (
                    (
                        await session.execute(
                            select(AuditLog.id).where(column == uid).limit(ANONYMISE_SLICE)
                        )
                    )
                    .scalars()
                    .all()
                )
                if not ids:
                    break
                await session.execute(update(AuditLog).where(AuditLog.id.in_(ids)).values(**values))
                if commit_slices:
                    await session.commit()
                if len(ids) < ANONYMISE_SLICE:
                    break
        # PRIV-300: a few events keep the person's id inside `details` (the member of an app, the
        # owner of a token, whose password was reset); they are found by event, then by the text
        last_id = 0
        while True:
            rows = (
                (
                    await session.execute(
                        select(AuditLog)
                        .where(
                            AuditLog.id > last_id,
                            AuditLog.event.in_(DETAIL_ID_EVENTS),
                            cast(AuditLog.details, String).contains(uid),
                        )
                        .order_by(AuditLog.id)
                        .limit(ANONYMISE_SLICE)
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                row.details = {k: (pseudonym if v == uid else v) for k, v in row.details.items()}
            if len(rows) < ANONYMISE_SLICE:
                break
            await session.flush()
            if commit_slices:
                await session.commit()
            last_id = rows[-1].id
            for row in rows:
                session.expunge(row)
        # PRIV-015: an admin's id sits in the details of every row an impersonated session wrote
        last_id = 0
        while True:
            rows = (
                (
                    await session.execute(
                        select(AuditLog)
                        .where(AuditLog.id > last_id, cast(AuditLog.details, String).contains(uid))
                        .order_by(AuditLog.id)
                        .limit(ANONYMISE_SLICE)
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                if row.details.get("impersonator_id") == uid:
                    row.details = {**row.details, "impersonator_id": pseudonym}
            if len(rows) < ANONYMISE_SLICE:
                break
            await session.flush()
            if commit_slices:
                await session.commit()
            last_id = rows[-1].id
            for row in rows:
                session.expunge(row)
