# SPDX-License-Identifier: Apache-2.0
"""Changing `secret_key` without losing what it protects (`qauth rotate-secret`).

`secret_key` encrypts the stored signing keys, single sign-on provider secrets, mail and log-delivery
passwords and authenticator secrets, and it keys the hashes of recovery codes and of failed-sign-in
identifiers. To change it: start the servers with the new key as `secret_key` and the old one as
`secret_key_previous` (values written under either can be read), run this once to re-encrypt
everything under the new key, and later drop `secret_key_previous`. The run is one transaction: it
changes everything or nothing, and a value that neither key opens stops it (nothing is written)
unless told to skip it.

Rolling back is the same run with the two keys swapped.

What cannot be carried over: a keyed hash cannot be re-keyed without the value it was made from.
Unused recovery codes and the failed-sign-in identifiers in the audit log keep their old-key hash;
they keep working only while `secret_key_previous` is set (a recovery code is also replaced when its
owner makes new ones). Lockout counters are short-lived and simply start again.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from ..audit import NO_CONTEXT, Actor, Events
from ..errors import AuthError
from ..models import InstanceSetting, ProjectMfa, SigningKey, SsoProvider, User

if TYPE_CHECKING:
    from ..app import Qauth

CLI_ACTOR = Actor("system", "cli", "")
PAGE = 500

# (what it is called in the report, model, column)
ENCRYPTED: tuple[tuple[str, Any, str], ...] = (
    ("signing keys", SigningKey, "private_enc"),
    ("single sign-on provider secrets", SsoProvider, "client_secret_enc"),
    ("authenticator secrets", User, "mfa_secret_enc"),
    ("authenticator secrets being set up", User, "mfa_pending_enc"),
    ("app authenticator secrets", ProjectMfa, "secret_enc"),
    ("app authenticator secrets being set up", ProjectMfa, "pending_enc"),
)
NOT_CARRIED = (
    "unused recovery codes (keyed hashes): accepted under the previous key while secret_key_previous is set",
    "failed-sign-in identifiers in the audit log (keyed hashes): looked up under both keys while secret_key_previous is set",
    "known sign-in addresses (keyed hashes): looked up under both keys while secret_key_previous is set, then written under the current key only",
    "lockout and rate-limit counters (keyed): they start again",
)


@dataclass
class RotationReport:
    dry_run: bool
    rotated: dict[str, int] = field(default_factory=dict)  # re-encrypted now
    current: dict[str, int] = field(default_factory=dict)  # already under the current key
    unreadable: dict[str, int] = field(default_factory=dict)  # neither key opens them
    skipped: bool = False  # unreadable values were left as they are
    not_carried_over: tuple[str, ...] = NOT_CARRIED

    def as_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "rotated": self.rotated,
            "already_current": self.current,
            "unreadable": self.unreadable,
            "not_carried_over": list(self.not_carried_over),
        }


class SecretRotation:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    def _count(self, bucket: dict[str, int], name: str) -> None:
        bucket[name] = bucket.get(name, 0) + 1

    def _one(self, report: RotationReport, name: str, value: str, apply: Any) -> None:
        box = self.q.box
        if box.is_current(value):
            self._count(report.current, name)
            return
        try:
            fresh = box.rotate(value)
        except AuthError:
            self._count(report.unreadable, name)
            return
        self._count(report.rotated, name)
        if not report.dry_run:
            apply(fresh)

    async def run(
        self,
        session: AsyncSession,
        *,
        dry_run: bool = False,
        skip_unreadable: bool = False,
    ) -> RotationReport:
        """Re-encrypt everything stored under `secret_key_previous` under `secret_key`. With
        `dry_run` only count. Raises `secret_unreadable` (writing nothing) if some value is opened
        by neither key, unless `skip_unreadable`."""
        q = self.q
        if q.config.secret_key_previous is None:
            raise AuthError("secret_key_previous_missing", status=422)
        report = RotationReport(dry_run=dry_run)

        for name, model, column in ENCRYPTED:
            pks = list(model.__table__.primary_key.columns)
            offset = 0
            while True:
                rows = (
                    (
                        await session.execute(
                            select(model)
                            .where(
                                getattr(model, column).is_not(None), getattr(model, column) != ""
                            )  # "": a retired key's dropped secret
                            .order_by(*pks)
                            .limit(PAGE)
                            .offset(offset)
                            .with_for_update()  # a concurrent write to the row must not be lost
                        )
                    )
                    .scalars()
                    .all()
                )
                if not rows:
                    break
                for row in rows:
                    self._one(
                        report,
                        name,
                        getattr(row, column),
                        lambda fresh, r=row, c=column: setattr(r, c, fresh),
                    )
                offset += PAGE

        settings = (await session.execute(select(InstanceSetting))).scalars().all()
        for row in settings:
            if not isinstance(row.value, dict):  # SEC-390: some settings are a bare true/false
                continue
            for key, value in list(row.value.items()):
                if key.endswith("_enc") and isinstance(value, str) and value:

                    def apply(fresh: str, r: InstanceSetting = row, k: str = key) -> None:
                        r.value = {**r.value, k: fresh}
                        flag_modified(r, "value")

                    self._one(report, "mail and log-delivery passwords", value, apply)

        if report.unreadable and not skip_unreadable:
            await session.rollback()
            raise AuthError(
                "secret_unreadable", status=500, unreadable=sum(report.unreadable.values())
            )
        report.skipped = bool(report.unreadable)
        if dry_run:
            await session.rollback()
            return report
        q.audit.write(
            session,
            Events.SECRET_ROTATED,
            actor=CLI_ACTOR,
            ctx=NO_CONTEXT,
            details={
                "rotated": sum(report.rotated.values()),
                "unreadable": sum(report.unreadable.values()),
            },
        )
        await session.commit()
        return report
