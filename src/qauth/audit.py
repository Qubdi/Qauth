# SPDX-License-Identifier: Apache-2.0
"""Audit log: append-only rows written in the same transaction as the action they record."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import RequestContext
from .crypto import KeyedHasher
from .models import AuditLog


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
    STEP_UP = "auth.step_up"
    BOOTSTRAP = "user.bootstrap"
    REGISTERED = "user.registered"
    CREATED_BY_ADMIN = "user.created_by_admin"
    DISABLED = "user.disabled"
    ENABLED = "user.enabled"
    INVITATION_CREATED = "invitation.created"
    INVITATION_REVOKED = "invitation.revoked"
    INVITATION_REDEEMED = "invitation.redeemed"
    INVITATION_REJECTED = "invitation.rejected"
    API_TOKEN_CREATED = "api_token.created"
    API_TOKEN_REVOKED = "api_token.revoked"
    ROLE_ASSIGNED = "role.assigned"
    ROLE_REMOVED = "role.removed"
    KEY_ROTATED = "key.rotated"


@dataclass(frozen=True)
class Actor:
    type: str = "system"  # user | token | system
    id: str = ""
    email: str = ""


NO_ACTOR = Actor()
NO_CONTEXT = RequestContext()

_SENSITIVE = re.compile(
    r"pass|secret|token|code|hash|authorization|cookie|credential|key", re.IGNORECASE
)
_MAX_DETAILS_CHARS = 4000


def redact(value: Any) -> Any:
    """Strip anything that looks like a credential from a `details` payload."""
    if isinstance(value, dict):
        return {
            str(k): "[redacted]" if _SENSITIVE.search(str(k)) else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


class AuditWriter:
    def __init__(self, product: str, hasher: KeyedHasher, clock: Callable[[], datetime]) -> None:
        self._product = product
        self._hasher = hasher
        self._clock = clock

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
    ) -> AuditLog:
        """Add a row to `session`. The caller commits, so the row lives or dies with the action.
        `identifier` (for example a login email) is stored only as a keyed hash."""
        clean = redact(details or {})
        if identifier is not None:
            clean["identifier_hash"] = self._hasher.hash(identifier)
        if len(str(clean)) > _MAX_DETAILS_CHARS:
            clean = {"truncated": True}
        row = AuditLog(
            occurred_at=self._clock(),
            event=event,
            outcome=outcome,
            product=self._product,
            scope_type=scope_type,
            scope_id=scope_id,
            actor_type=actor.type,
            actor_id=actor.id,
            actor_email=actor.email,
            target_type=target_type,
            target_id=target_id,
            ip=ctx.ip[:64],
            user_agent=ctx.user_agent[:400],
            request_id=ctx.request_id[:64],
            details=clean,
        )
        session.add(row)
        return row

    async def query(
        self,
        session: AsyncSession,
        *,
        event: str | None = None,
        outcome: str | None = None,
        actor_id: str | None = None,
        target_id: str | None = None,
        scope_type: str | None = None,
        scope_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        before_id: int | None = None,
        limit: int = 100,
    ) -> list[AuditLog]:
        """Newest first. Page with `before_id` (the smallest id of the previous page)."""
        stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(max(1, min(limit, 1000)))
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
        if since is not None:
            stmt = stmt.where(AuditLog.occurred_at >= since)
        if until is not None:
            stmt = stmt.where(AuditLog.occurred_at < until)
        if before_id is not None:
            stmt = stmt.where(AuditLog.id < before_id)
        return list((await session.execute(stmt)).scalars().all())

    async def purge(self, session: AsyncSession, retention_days: int) -> int:
        """Maintenance job: delete rows older than the retention period. In production this runs
        under a separate database role, because the application role may only INSERT and SELECT."""
        cutoff = self._clock() - timedelta(days=retention_days)
        result = await session.execute(delete(AuditLog).where(AuditLog.occurred_at < cutoff))
        await session.commit()
        return int(result.rowcount or 0)  # type: ignore[attr-defined]
