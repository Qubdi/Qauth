# SPDX-License-Identifier: Apache-2.0
"""Reports for administrators: who is in the system, how people sign in, how strong that sign-in is,
and what the apps use. Everything is computed from the tables qauth already keeps (users,
sessions, the audit log), so there is nothing extra to store and nothing to keep in step.

Counts that come from the audit log only reach back as far as the log is kept
(`audit_retention_days`), so a long period on a young or trimmed log shows what is there.
"""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import Date, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import Events, _csv_safe
from ..errors import AuthError
from ..models import (
    INSTANCE_REALM_ID,
    AuditLog,
    AuthSession,
    Invitation,
    OidcClient,
    ProjectMember,
    ProjectMfa,
    RoleAssignment,
    User,
)

APPS_LIMIT = 200  # the most applications one report lists, busiest first

if TYPE_CHECKING:
    from ..app import Qauth

MAX_DAYS = 90
EXPORTS = ("sign_ins", "people", "apps", "events")
MAX_ROWS = 10_000


def _pct(part: int, whole: int) -> int:
    return round(100 * part / whole) if whole else 0


class ReportService:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    @staticmethod
    def _days(days: int) -> int:
        if not 1 <= days <= MAX_DAYS:
            raise AuthError("invalid_report_period", status=422)
        return days

    async def _count(self, session: AsyncSession, *where: Any) -> int:
        return (
            await session.execute(
                select(func.count())
                .select_from(User)
                .where(User.realm_id == INSTANCE_REALM_ID, *where)  # QAuth's own people only
            )
        ).scalar_one()

    # ---- the overview ----

    async def overview(self, session: AsyncSession, days: int = 30) -> dict[str, Any]:
        days = self._days(days)
        now = self.q.clock()
        since = now - timedelta(days=days)
        return {
            "days": days,
            "since": since.isoformat(),
            "generated_at": now.isoformat(),
            "people": await self._people(session, since),
            "sign_ins": await self._sign_ins(session, since, days, now),
            "assurance": await self._assurance(session, now),
            "registration": await self._registration(session, since, now),
            "apps": await self._apps(session, since),
            "roles": await self._roles(session),
            "events": await self._events(session, since),
        }

    async def _people(self, session: AsyncSession, since: Any) -> dict[str, Any]:
        total = await self._count(session)
        active = await self._count(session, User.status == "active")
        with_2fa = await self._count(session, User.mfa_enabled.is_(True), User.status == "active")
        admins = await self._count(session, User.is_admin.is_(True), User.status == "active")
        admins_2fa = await self._count(
            session, User.is_admin.is_(True), User.status == "active", User.mfa_enabled.is_(True)
        )
        quiet = await self._count(
            session,
            User.status == "active",
            (User.last_login_at.is_(None)) | (User.last_login_at < since),
        )
        return {
            "total": total,
            "active": active,
            "disabled": total - active,
            "admins": admins,
            "admins_with_2fa": admins_2fa,
            "with_2fa": with_2fa,
            "with_2fa_percent": _pct(with_2fa, active),
            "unverified": await self._count(
                session, User.status == "active", User.email_verified.is_(False)
            ),
            "joined": await self._count(session, User.created_at >= since),
            "self_registered": await self._count(session, User.self_registered.is_(True)),
            "signed_in": active - quiet,
            "inactive": quiet,
        }

    async def _sign_ins(
        self, session: AsyncSession, since: Any, days: int, now: Any
    ) -> dict[str, Any]:
        # counted in SQL: one row per (day, event, method), however many sign-ins there were
        if session.get_bind().dialect.name == "postgresql":
            day_expr = func.to_char(func.timezone("UTC", AuditLog.occurred_at), "YYYY-MM-DD")
        else:
            day_expr = func.strftime("%Y-%m-%d", AuditLog.occurred_at)
        # labelled, so GROUP BY names the output column instead of repeating the expression
        # (with bound parameters Postgres would not see the two as the same)
        day_col = day_expr.label("day")
        method_col = func.coalesce(AuditLog.details["method"].as_string(), "password").label(
            "method"
        )
        rows = (
            await session.execute(
                select(day_col, AuditLog.event, method_col, func.count())
                .where(
                    AuditLog.realm_id == INSTANCE_REALM_ID,  # QAuth's own people, not an app's
                    AuditLog.occurred_at >= since,
                    AuditLog.event.in_((Events.SIGN_IN, Events.SIGN_IN_FAILED)),
                )
                .group_by(day_col, AuditLog.event, method_col)
            )
        ).all()
        per_day: dict[str, list[int]] = {}
        for offset in range(days + 1):
            per_day[(since + timedelta(days=offset)).date().isoformat()] = [0, 0]
        methods: Counter[str] = Counter()
        for when, event, method, n in rows:
            day = per_day.setdefault(str(when), [0, 0])
            if event == Events.SIGN_IN:
                day[0] += int(n)
                methods[str(method).split(":")[0]] += int(n)
            else:
                day[1] += int(n)
        ok = sum(d[0] for d in per_day.values())
        failed = sum(d[1] for d in per_day.values())
        lockouts = (
            await session.execute(
                select(func.count())
                .select_from(AuditLog)
                .where(
                    AuditLog.realm_id == INSTANCE_REALM_ID,
                    AuditLog.occurred_at >= since,
                    AuditLog.event == Events.LOCKOUT,
                )
            )
        ).scalar_one()
        return {
            "ok": ok,
            "failed": failed,
            "failed_percent": _pct(failed, ok + failed),
            "lockouts": lockouts,
            "by_day": [{"day": d, "ok": v[0], "failed": v[1]} for d, v in sorted(per_day.items())],
            "by_method": [{"method": m, "count": c} for m, c in methods.most_common()],
        }

    async def _assurance(self, session: AsyncSession, now: Any) -> dict[str, Any]:
        live = (
            AuthSession.revoked_at.is_(None),
            (AuthSession.expires_at.is_(None)) | (AuthSession.expires_at > now),
        )
        # SRV-372: only the instance realm's own people; each pool's sessions are its own
        levels = dict(
            (
                await session.execute(
                    select(AuthSession.aal, func.count())
                    .select_from(AuthSession)
                    .join(User, User.id == AuthSession.user_id)
                    .where(*live, User.realm_id == INSTANCE_REALM_ID)
                    .group_by(AuthSession.aal)
                )
            ).all()
        )
        one, two = int(levels.get(1, 0)), int(levels.get(2, 0))
        # People who could be at two factors but are signed in with one (single sign-on)
        weak = (
            await session.execute(
                select(func.count(func.distinct(AuthSession.user_id)))
                .select_from(AuthSession)
                .join(User, User.id == AuthSession.user_id)
                .where(
                    *live,
                    AuthSession.aal < 2,
                    User.mfa_enabled.is_(True),
                    User.realm_id == INSTANCE_REALM_ID,
                )
            )
        ).scalar_one()
        return {
            "sessions": one + two,
            "aal1": one,
            "aal2": two,
            "aal2_percent": _pct(two, one + two),
            "enrolled_on_one_factor": int(weak),
        }

    async def _registration(self, session: AsyncSession, since: Any, now: Any) -> dict[str, Any]:
        async def events(name: str) -> int:
            return (
                await session.execute(
                    select(func.count())
                    .select_from(AuditLog)
                    .where(
                        AuditLog.realm_id == INSTANCE_REALM_ID,
                        AuditLog.occurred_at >= since,
                        AuditLog.event == name,
                    )
                )
            ).scalar_one()

        outstanding = (
            await session.execute(
                select(func.count())
                .select_from(Invitation)
                .where(
                    Invitation.revoked_at.is_(None),
                    Invitation.expires_at > now,
                    Invitation.uses < Invitation.max_uses,
                    Invitation.project.is_(None),  # an app's invitations belong to its pool
                )
            )
        ).scalar_one()
        return {
            "mode": await self.q.signup.mode(session),
            "invitations_created": await events(Events.INVITATION_CREATED),
            "invitations_redeemed": await events(Events.INVITATION_REDEEMED),
            "invitations_rejected": await events(Events.INVITATION_REJECTED),
            "invitations_outstanding": outstanding,
            "registered": await events(Events.REGISTERED),
        }

    async def _apps(self, session: AsyncSession, since: Any) -> list[dict[str, Any]]:
        names = dict(
            (
                await session.execute(
                    select(OidcClient.client_id, OidcClient.name)
                    .order_by(OidcClient.client_id)
                    .limit(APPS_LIMIT)
                )
            ).all()
        )
        issued = dict(
            (
                await session.execute(
                    select(AuditLog.target_id, func.count())
                    .where(
                        AuditLog.occurred_at >= since,
                        AuditLog.event == Events.OIDC_TOKEN,
                        AuditLog.outcome == "success",
                    )
                    .group_by(AuditLog.target_id)
                )
            ).all()
        )
        denied = dict(
            (
                await session.execute(
                    select(AuditLog.target_id, func.count())
                    .where(AuditLog.occurred_at >= since, AuditLog.event == Events.OIDC_FAILED)
                    .group_by(AuditLog.target_id)
                )
            ).all()
        )
        out = [
            {
                "client_id": cid,
                "name": names.get(cid, cid),
                "sign_ins": int(issued.get(cid, 0)),
                "failed": int(denied.get(cid, 0)),
            }
            for cid in sorted({*names, *issued})
        ]
        out.sort(key=lambda a: (-a["sign_ins"], a["name"].lower()))
        return out[:APPS_LIMIT]

    async def _roles(self, session: AsyncSession) -> list[dict[str, Any]]:
        rows = (
            await session.execute(
                select(RoleAssignment.role, func.count(func.distinct(RoleAssignment.user_id)))
                .join(User, User.id == RoleAssignment.user_id)
                .where(User.realm_id == INSTANCE_REALM_ID)
                .group_by(RoleAssignment.role)
                .order_by(RoleAssignment.role)
            )
        ).all()
        return [{"role": r, "people": int(n)} for r, n in rows]

    async def _events(self, session: AsyncSession, since: Any) -> list[dict[str, Any]]:
        rows = (
            await session.execute(
                select(AuditLog.event, AuditLog.outcome, func.count())
                .where(AuditLog.realm_id == INSTANCE_REALM_ID, AuditLog.occurred_at >= since)
                .group_by(AuditLog.event, AuditLog.outcome)
            )
        ).all()
        merged: dict[str, list[int]] = {}
        for event, outcome, n in rows:
            entry = merged.setdefault(event, [0, 0])
            entry[1 if outcome == "failure" else 0] += int(n)
        out = [{"event": e, "ok": v[0], "failed": v[1]} for e, v in merged.items()]
        return sorted(out, key=lambda r: (-(r["ok"] + r["failed"]), r["event"]))

    # ---- one project ----

    async def project(
        self, session: AsyncSession, client_id: str, days: int = 30
    ) -> dict[str, Any]:
        """The same kind of numbers, for one project: its people, its sign-ins, its roles."""
        days = self._days(days)
        client = await self.q.projects._client(session, client_id)
        now = self.q.clock()
        since = now - timedelta(days=days)

        async def count(model: Any, *where: Any) -> int:
            return (
                await session.execute(select(func.count()).select_from(model).where(*where))
            ).scalar_one()

        members = await count(ProjectMember, ProjectMember.client_id == client_id)
        with_2fa = await count(
            ProjectMfa, ProjectMfa.client_id == client_id, ProjectMfa.enabled.is_(True)
        )
        # SRV-060: counted by day and event in SQL; no audit row is loaded
        if session.get_bind().dialect.name == "postgresql":
            day_of = cast(func.timezone("UTC", AuditLog.occurred_at), Date)
        else:
            day_of = func.date(AuditLog.occurred_at)
        scope = (
            AuditLog.occurred_at >= since,
            AuditLog.target_type == "oidc_client",
            AuditLog.target_id == client_id,
        )
        per_day: dict[str, list[int]] = {
            (since + timedelta(days=i)).date().isoformat(): [0, 0] for i in range(days + 1)
        }
        counted = (
            await session.execute(
                select(day_of, AuditLog.event, func.count())
                .where(*scope, AuditLog.event.in_((Events.OIDC_TOKEN, Events.OIDC_FAILED)))
                .group_by(day_of, AuditLog.event)
            )
        ).all()
        for when, event, n in counted:
            day = per_day.setdefault(str(when)[:10], [0, 0])
            day[0 if event == Events.OIDC_TOKEN else 1] += int(n)
        signed_in = int(
            (
                await session.execute(
                    select(func.count(AuditLog.actor_id.distinct())).where(
                        *scope, AuditLog.event == Events.OIDC_TOKEN
                    )
                )
            ).scalar_one()
        )
        ok = sum(d[0] for d in per_day.values())
        failed = sum(d[1] for d in per_day.values())
        administrators = int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(ProjectMember)
                    .where(ProjectMember.client_id == client_id, ProjectMember.is_admin.is_(True))
                )
            ).scalar_one()
        )
        events = (
            await session.execute(
                select(AuditLog.event, AuditLog.outcome, func.count())
                .where(
                    AuditLog.occurred_at >= since,
                    AuditLog.target_type == "oidc_client",
                    AuditLog.target_id == client_id,
                )
                .group_by(AuditLog.event, AuditLog.outcome)
            )
        ).all()
        merged: dict[str, list[int]] = {}
        for event, outcome, n in events:
            merged.setdefault(event, [0, 0])[1 if outcome == "failure" else 0] += int(n)
        return {
            "days": days,
            "name": client.name,
            "generated_at": now.isoformat(),
            "members": members,
            "with_2fa": with_2fa,
            "with_2fa_percent": _pct(with_2fa, members),
            "signed_in": signed_in,
            "sign_ins": {
                "ok": ok,
                "failed": failed,
                "by_day": [
                    {"day": d, "ok": v[0], "failed": v[1]} for d, v in sorted(per_day.items())
                ],
            },
            "administrators": administrators,
            "events": sorted(
                ({"event": e, "ok": v[0], "failed": v[1]} for e, v in merged.items()),
                key=lambda r: (-(r["ok"] + r["failed"]), r["event"]),
            ),
        }

    # ---- spreadsheets ----

    async def export(self, session: AsyncSession, kind: str, days: int = 30) -> str:
        if kind not in EXPORTS:
            raise AuthError("not_found", status=404)
        days = self._days(days)
        header: list[str]
        rows: list[list[Any]]
        truncated = False
        if kind == "sign_ins":
            data = await self._sign_ins(
                session, self.q.clock() - timedelta(days=days), days, self.q.clock()
            )
            header = ["day", "successful", "failed"]
            rows = [[d["day"], d["ok"], d["failed"]] for d in data["by_day"]]
        elif kind == "apps":
            header = ["client_id", "name", "sign_ins", "failed"]
            apps = await self._apps(session, self.q.clock() - timedelta(days=days))
            rows = [[a["client_id"], a["name"], a["sign_ins"], a["failed"]] for a in apps]
        elif kind == "events":
            header = ["event", "successful", "failed"]
            events = await self._events(session, self.q.clock() - timedelta(days=days))
            rows = [[e["event"], e["ok"], e["failed"]] for e in events]
        else:
            header = [
                "email",
                "name",
                "status",
                "admin",
                "two_step",
                "email_verified",
                "joined_by",
                "created",
                "last_sign_in",
            ]
            users = (
                (
                    await session.execute(
                        select(User)
                        .where(User.realm_id == INSTANCE_REALM_ID)
                        .order_by(User.created_at)
                        .limit(MAX_ROWS + 1)  # one more, to know whether the list was cut
                    )
                )
                .scalars()
                .all()
            )
            cut = len(users) > MAX_ROWS
            users = users[:MAX_ROWS]
            truncated = cut
            rows = [
                [
                    u.email,
                    u.display_name,
                    u.status,
                    "yes" if u.is_admin else "no",
                    "yes" if u.mfa_enabled else "no",
                    "yes" if u.email_verified else "no",
                    "open sign-up" if u.self_registered else "invitation or admin",
                    u.created_at.isoformat(),
                    u.last_login_at.isoformat() if u.last_login_at else "",
                ]
                for u in users
            ]
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(header)
        for row in rows:
            writer.writerow([_csv_safe(v) for v in row])
        if truncated:  # SRV-105: never cut silently
            writer.writerow([f"# truncated: only the first {MAX_ROWS} rows are listed"])
        return out.getvalue()
