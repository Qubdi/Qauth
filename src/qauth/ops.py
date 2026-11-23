# SPDX-License-Identifier: Apache-2.0
"""Health and metrics, for load balancers and monitoring."""

from __future__ import annotations

import time
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .models import (
    AuditLog,
    AuthSession,
    OutboxMessage,
    SigningKey,
    ThrottleCounter,
    User,
)

if TYPE_CHECKING:
    from .app import Qauth


BIG_TABLE_ROWS = 100_000  # from here on Postgres row counts are read from statistics


class Ops:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self._counts: tuple[float, dict[str, int]] | None = None

    async def _table_count(self, session: AsyncSession, model: Any) -> int:
        """Rows in a big table. On Postgres a large table is estimated from the planner's
        statistics (instant, within a few percent); a small one, or any other database, is
        counted exactly."""
        if session.get_bind().dialect.name == "postgresql":
            estimate = (
                await session.execute(
                    text("SELECT reltuples::bigint FROM pg_class WHERE oid = to_regclass(:name)"),
                    {"name": model.__tablename__},
                )
            ).scalar()
            if estimate is not None and estimate >= BIG_TABLE_ROWS:
                return int(estimate)
        return (await session.execute(select(func.count()).select_from(model))).scalar_one()

    async def _big_counts(self, session: AsyncSession) -> dict[str, int]:
        """Row counts of the large tables (audit, throttle, live sessions), kept for 30 seconds
        in this process: counting them is a full scan and monitoring scrapes often."""
        if self._counts is not None and time.monotonic() - self._counts[0] < 30:
            return self._counts[1]
        counts = {
            "throttle_rows": await self._table_count(session, ThrottleCounter),
            "audit_rows": await self._table_count(session, AuditLog),
            "sessions_active": (
                await session.execute(
                    select(func.count())
                    .select_from(AuthSession)
                    .where(AuthSession.revoked_at.is_(None))
                )
            ).scalar_one(),
        }
        self._counts = (time.monotonic(), counts)
        return counts

    async def status(self, session: AsyncSession) -> str:
        """`ok`, `degraded` (Redis is down but Postgres carries on) or `down` (no database).
        Cheap enough for a load balancer probe, and reveals nothing about the data."""
        try:
            await session.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001  (any database failure means "down")
            return "down"
        ping = self.q.stores.ping
        if ping is not None and not await ping():
            return "degraded"
        return "ok"

    async def health(self, session: AsyncSession) -> dict[str, Any]:
        """The detailed view for administrators."""
        q, now = self.q, self.q.clock()
        status = await self.status(session)
        if status == "down":
            return {"status": "down"}

        async def scalar(stmt: Any) -> Any:
            return (await session.execute(stmt)).scalar()

        oldest = await scalar(
            select(func.min(OutboxMessage.created_at)).where(OutboxMessage.status == "pending")
        )
        newest_key = await scalar(
            select(func.max(SigningKey.created_at)).where(SigningKey.retired_at.is_(None))
        )
        hour = now - timedelta(hours=1)
        users = dict(
            (await session.execute(select(User.status, func.count()).group_by(User.status))).all()
        )
        return {
            "status": status,
            "backend": q.stores.backend,
            "redis": "disabled" if q.stores.ping is None else ("ok" if status == "ok" else "down"),
            "email": {
                "enabled": await q.email.enabled(session),
                "outbox": await q.email.stats(session),
                "oldest_pending_seconds": int((now - oldest).total_seconds()) if oldest else 0,
            },
            "users": {"active": users.get("active", 0), "disabled": users.get("disabled", 0)},
            "signing_key_age_days": int((now - newest_key).days) if newest_key else None,
            **await self._big_counts(session),
            "failed_sign_ins_last_hour": await scalar(
                select(func.count())
                .select_from(AuditLog)
                .where(AuditLog.event == "auth.sign_in_failed", AuditLog.occurred_at >= hour)
            ),
            "lockouts_last_hour": await scalar(
                select(func.count())
                .select_from(AuditLog)
                .where(AuditLog.event == "auth.lockout", AuditLog.occurred_at >= hour)
            ),
            "audit_sink_lag": await q.sinks.lag(session),
        }

    async def metrics(self, session: AsyncSession) -> str:
        """Prometheus text format (gauges read from the database at scrape time)."""
        h = await self.health(session)
        if h["status"] == "down":
            return "# HELP qauth_up 1 if the database answers\n# TYPE qauth_up gauge\nqauth_up 0\n"
        lines: list[str] = []

        def gauge(name: str, help_text: str, samples: dict[str, float] | float) -> None:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} gauge")
            if isinstance(samples, dict):
                for labels, value in samples.items():
                    lines.append(f"{name}{{{labels}}} {value}")
            else:
                lines.append(f"{name} {samples}")

        gauge("qauth_up", "1 if the database answers", 1)
        gauge(
            "qauth_degraded",
            "1 if Redis is configured but unreachable",
            1 if h["status"] == "degraded" else 0,
        )
        gauge(
            "qauth_users", "Accounts by status", {f'status="{k}"': v for k, v in h["users"].items()}
        )
        gauge("qauth_sessions_active", "Sessions not revoked", h["sessions_active"])
        gauge(
            "qauth_outbox_messages",
            "Queued email by status",
            {f'status="{k}"': v for k, v in h["email"]["outbox"].items()},
        )
        gauge(
            "qauth_outbox_oldest_pending_seconds",
            "Age of the oldest queued email",
            h["email"]["oldest_pending_seconds"],
        )
        gauge("qauth_throttle_rows", "Rows in the throttle table", h["throttle_rows"])
        gauge("qauth_audit_rows", "Rows in the audit log", h["audit_rows"])
        gauge(
            "qauth_failed_sign_ins_1h",
            "Failed sign-ins in the last hour",
            h["failed_sign_ins_last_hour"],
        )
        gauge("qauth_lockouts_1h", "Lockouts in the last hour", h["lockouts_last_hour"])
        if h["signing_key_age_days"] is not None:
            gauge(
                "qauth_signing_key_age_days",
                "Age of the newest signing key",
                h["signing_key_age_days"],
            )
        if h["audit_sink_lag"]:
            gauge(
                "qauth_audit_sink_lag",
                "Audit events a sink has not received",
                {f'sink="{k}"': v for k, v in h["audit_sink_lag"].items()},
            )
        return "\n".join(lines) + "\n"
