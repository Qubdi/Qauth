# SPDX-License-Identifier: Apache-2.0
"""Health and metrics, for load balancers and monitoring."""

from __future__ import annotations

import time
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import (
    INSTANCE_REALM_ID,
    AppEvent,
    AuditLog,
    AuthSession,
    OutboxMessage,
    Realm,
    SigningKey,
    ThrottleCounter,
    User,
)

if TYPE_CHECKING:
    from ..app import Qauth


BIG_TABLE_ROWS = 100_000  # from here on Postgres row counts are read from statistics
MAX_POOL_SERIES = 500  # past this many pools the per-pool series are left out (label cardinality)


def _label(value: object) -> str:
    """A Prometheus label value: backslash, quote and newline escaped."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Ops:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self._counts: tuple[float, dict[str, int]] | None = None
        self._status_counts_cache: tuple[float, dict[str, dict[str, int]]] | None = None  # DB-328
        self._pool_series: tuple[float, list[tuple[str, str, Any]]] | None = None  # SRV-106

    async def _table_count(self, session: AsyncSession, model: Any) -> int:
        """Rows in a big table. On Postgres a large table is estimated from the planner's
        statistics (instant, within a few percent); a small one, or any other database, is
        counted exactly."""
        if session.get_bind().dialect.name == "postgresql":
            estimate = (
                await session.execute(
                    # DB-023: a partitioned parent has no estimate of its own (-1), so add up its
                    # partitions' (a partition never analysed, -1, counts as none)
                    text(
                        "SELECT CASE WHEN c.relkind = 'p' THEN (SELECT COALESCE(sum(GREATEST(ch.reltuples, 0)), 0)"
                        "::bigint FROM pg_inherits i JOIN pg_class ch ON ch.oid = i.inhrelid "
                        "WHERE i.inhparent = c.oid) ELSE c.reltuples::bigint END "
                        "FROM pg_class c WHERE c.oid = to_regclass(:name)"
                    ),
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

    async def _status_counts(
        self, session: AsyncSession, *, cached: bool = False
    ) -> dict[str, dict[str, int]]:
        """Rows by status of users, outbox and app events (DB-328: three GROUP BYs). A metrics scrape
        passes `cached` and gets the answer kept for 30 seconds in this process, like `_big_counts`;
        the administrator's health view is always fresh."""
        c = self._status_counts_cache
        if cached and c is not None and time.monotonic() - c[0] < 30:
            return c[1]
        counts = {
            "users": dict(
                (
                    await session.execute(select(User.status, func.count()).group_by(User.status))
                ).all()
            ),
            "outbox": await self.q.email.stats(session),
            "events": dict(
                (
                    await session.execute(
                        select(AppEvent.status, func.count()).group_by(AppEvent.status)
                    )
                ).all()
            ),
        }
        self._status_counts_cache = (time.monotonic(), counts)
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

    async def health(self, session: AsyncSession, *, cached: bool = False) -> dict[str, Any]:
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
        counts = await self._status_counts(session, cached=cached)
        users = counts["users"]
        return {
            "status": status,
            "backend": q.stores.backend,
            "redis": "disabled" if q.stores.ping is None else ("ok" if status == "ok" else "down"),
            # whether this copy hears the others' changes at once ("local": no Redis, one copy)
            "replica": q.replica_status()
            if q.replica_status is not None
            else {"state": "disabled"},
            "changes": "local"
            if q.stores.bus is None
            else ("listening" if q.invalidation.listening else "not listening"),
            "email": {
                "enabled": await q.email.enabled(session),
                "outbox": counts["outbox"],
                "oldest_pending_seconds": int((now - oldest).total_seconds()) if oldest else 0,
            },
            "users": {"active": users.get("active", 0), "disabled": users.get("disabled", 0)},
            "signing_key_age_days": int((now - newest_key).days) if newest_key else None,
            **await self._big_counts(session),
            "failed_sign_ins_last_hour": await scalar(
                select(func.count())
                .select_from(AuditLog)
                .where(
                    AuditLog.event == "auth.sign_in_failed",
                    AuditLog.occurred_at >= hour,
                    AuditLog.realm_id == INSTANCE_REALM_ID,
                )
            ),
            "lockouts_last_hour": await scalar(
                select(func.count())
                .select_from(AuditLog)
                .where(
                    AuditLog.event == "auth.lockout",
                    AuditLog.occurred_at >= hour,
                    AuditLog.realm_id == INSTANCE_REALM_ID,
                )
            ),
            "audit_sink_lag": await q.sinks.lag(session),
        }

    async def metrics(self, session: AsyncSession) -> str:
        """Prometheus text format (gauges read from the database at scrape time)."""
        h = await self.health(session, cached=True)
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
        await self._pool_metrics(
            session, gauge, (await self._status_counts(session, cached=True))["events"]
        )
        return "\n".join(lines) + "\n"

    async def _pool_metrics(
        self, session: AsyncSession, gauge: Any, events: dict[str, int]
    ) -> None:
        """Series per pool of people (QAuth's own is `qauth`) and for the apps' event queue.
        Counts only: no name, address or id of a person is ever a label or a value.
        The per-pool part scans users, audit rows and realms, so it is kept for 30 seconds in this
        process, like the big table counts (SRV-106); the queue counts by status are kept 30 s too (DB-328), the oldest-pending age is fresh."""
        if self._pool_series is not None and time.monotonic() - self._pool_series[0] < 30:
            for name, text_, value in self._pool_series[1]:
                gauge(name, text_, value)
        else:
            series: list[tuple[str, str, Any]] = []
            await self._per_pool_series(session, lambda *a: series.append(a))
            self._pool_series = (time.monotonic(), series)
            for name, text_, value in series:
                gauge(name, text_, value)
        await self._queue_series(session, gauge, events)

    async def _per_pool_series(self, session: AsyncSession, gauge: Any) -> None:
        now = self.q.clock()
        hour = now - timedelta(hours=1)
        pools = {INSTANCE_REALM_ID: "qauth"} | {
            r.id: r.slug for r in (await session.execute(select(Realm))).scalars()
        }
        if len(pools) <= MAX_POOL_SERIES:
            users: dict[str, float] = {}
            for realm_id, status, count in (
                await session.execute(
                    select(User.realm_id, User.status, func.count()).group_by(
                        User.realm_id, User.status
                    )
                )
            ).all():
                users[
                    f'pool="{_label(pools.get(realm_id, realm_id))}",status="{_label(status)}"'
                ] = count
            gauge("qauth_pool_users", "Accounts by pool and status", users)
            sign_ins: dict[str, float] = {}
            for realm_id, event, count in (
                await session.execute(
                    select(AuditLog.realm_id, AuditLog.event, func.count())
                    .where(
                        AuditLog.event.in_(("auth.sign_in", "auth.sign_in_failed")),
                        AuditLog.occurred_at >= hour,
                    )
                    .group_by(AuditLog.realm_id, AuditLog.event)
                )
            ).all():
                outcome = "ok" if event == "auth.sign_in" else "failed"
                sign_ins[f'pool="{_label(pools.get(realm_id, realm_id))}",outcome="{outcome}"'] = (
                    count
                )
            gauge("qauth_pool_sign_ins_1h", "Sign-ins in the last hour by pool", sign_ins)
            ages: dict[str, float] = {}
            for realm_id, newest in (
                await session.execute(
                    select(SigningKey.realm_id, func.max(SigningKey.created_at))
                    .where(SigningKey.retired_at.is_(None))
                    .group_by(SigningKey.realm_id)
                )
            ).all():
                ages[f'pool="{_label(pools.get(realm_id, realm_id))}"'] = (now - newest).days
            gauge("qauth_pool_signing_key_age_days", "Age of each pool's newest signing key", ages)

    async def _queue_series(
        self, session: AsyncSession, gauge: Any, events: dict[str, int]
    ) -> None:
        now = self.q.clock()
        gauge(
            "qauth_app_events",
            "Changes to people queued for apps, by status",
            {f'status="{k}"': v for k, v in events.items()},
        )
        oldest = (
            await session.execute(
                select(func.min(AppEvent.created_at)).where(
                    AppEvent.status.in_(("pending", "sending"))
                )
            )
        ).scalar()
        gauge(
            "qauth_app_events_oldest_pending_seconds",
            "Age of the oldest change an app has not been told about",
            int((now - oldest).total_seconds()) if oldest else 0,
        )
