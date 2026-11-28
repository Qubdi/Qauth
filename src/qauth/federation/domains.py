# SPDX-License-Identifier: Apache-2.0
"""Proof that a pool owns the email domains it lists.

A group's or app's administrator can list a company domain (`acme.com`) for self sign-up, or as the
domains a single sign-on provider accepts. Nothing stopped them listing a domain that is not theirs,
so someone else's staff could be let in. Now QAuth gives each listed domain a value to publish as a
DNS TXT record, checks it, and a domain rule counts **only for verified domains**: unverified ones
are kept (and shown as "not verified") but do nothing. Verified domains are looked at again from
time to time, and the log says when one stops being verified.

The record is a TXT record at `_qauth-challenge.<domain>` with the value `qauth-verification=<token>`.
Domain rules of QAuth's own pool are not affected: its administrators run the instance.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError, Conflict
from ..models import INSTANCE_REALM_ID, PoolDomain, SsoProvider
from .dns import DnsError, txt_lookup

if TYPE_CHECKING:
    from ..app import Qauth

RECORD_LABEL = "_qauth-challenge"
VALUE_PREFIX = "qauth-verification="


def clean_domain(value: str) -> str:
    domain = value.strip().lower().removeprefix("@").rstrip(".")
    if (
        not domain
        or "." not in domain
        or " " in domain
        or "@" in domain
        or len(domain) > 253
        or domain.startswith(".")
    ):
        raise AuthError("invalid_domain", status=422)
    return domain


VERIFY_TRIES, VERIFY_WINDOW = 10, 60  # lookups per domain per window (SRV-071)


class DomainService:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self.lookup: Any = None  # tests: an async callable `name -> list[str]` instead of real DNS

    async def _txt(self, name: str) -> list[str]:
        if self.lookup is not None:
            return list(await self.lookup(name))
        return await txt_lookup(name, servers=list(self.q.config.dns_servers) or None)

    @staticmethod
    def record_name(domain: str) -> str:
        return f"{RECORD_LABEL}.{domain}"

    @staticmethod
    def record_value(token: str) -> str:
        return f"{VALUE_PREFIX}{token}"

    # ---- what is tracked ----

    async def track(self, session: AsyncSession, realm_id: uuid.UUID, domains: list[str]) -> None:
        """Make sure every listed domain has a row (and so a value to publish). Does not commit."""
        if realm_id == INSTANCE_REALM_ID or not domains:
            return
        have = set(
            (
                await session.execute(
                    select(PoolDomain.domain).where(PoolDomain.realm_id == realm_id)
                )
            ).scalars()
        )
        now = self.q.clock()
        for domain in domains:
            if domain not in have:
                # SRV-091: a concurrent request may insert the same row; the savepoint turns that
                # lost race into "already tracked" instead of an IntegrityError (a 500)
                try:
                    async with session.begin_nested():
                        session.add(
                            PoolDomain(
                                realm_id=realm_id,
                                domain=domain,
                                token=secrets.token_hex(16),
                                created_at=now,
                            )
                        )
                except IntegrityError:
                    pass
                have.add(domain)

    async def listed(self, session: AsyncSession, realm_id: uuid.UUID) -> dict[str, list[str]]:
        """Every domain the pool lists, and where: `sign-up` and `provider:<slug>`."""
        out: dict[str, list[str]] = {}
        cfg = await self.q.signup.pool_settings(session, realm_id)
        for d in cfg["domains"]:
            out.setdefault(d, []).append("sign-up")
        for slug, domains in (
            await session.execute(
                select(SsoProvider.slug, SsoProvider.allowed_domains).where(
                    SsoProvider.realm_id == realm_id
                )
            )
        ).all():
            for d in domains or []:
                out.setdefault(d, []).append(f"provider:{slug}")
        return out

    async def status(self, session: AsyncSession, realm_id: uuid.UUID) -> list[dict[str, Any]]:
        """Each listed domain with whether it is verified and what to publish for it."""
        listed = await self.listed(session, realm_id)
        await self.track(session, realm_id, sorted(listed))
        await session.commit()
        rows = {
            r.domain: r
            for r in (
                await session.execute(select(PoolDomain).where(PoolDomain.realm_id == realm_id))
            ).scalars()
        }
        return [
            {
                "domain": d,
                "verified": rows[d].verified_at is not None,
                "verified_at": rows[d].verified_at.isoformat() if rows[d].verified_at else None,
                "checked_at": rows[d].checked_at.isoformat() if rows[d].checked_at else None,
                "used_for": used,
                "record_name": self.record_name(d),
                "record_value": self.record_value(rows[d].token),
            }
            for d, used in sorted(listed.items())
        ]

    async def verified(self, session: AsyncSession, realm_id: uuid.UUID) -> set[str]:
        if realm_id == INSTANCE_REALM_ID:
            return set()
        return set(
            (
                await session.execute(
                    select(PoolDomain.domain).where(
                        PoolDomain.realm_id == realm_id, PoolDomain.verified_at.is_not(None)
                    )
                )
            ).scalars()
        )

    async def effective(
        self, session: AsyncSession, realm_id: uuid.UUID, listed: list[str]
    ) -> list[str] | None:
        """The domains a rule that lists `listed` really accepts. `None` means the rule does not
        restrict (nothing listed). With domains listed, only the verified ones count, so a list
        with no verified domain accepts nobody."""
        if not listed:
            return None
        if realm_id == INSTANCE_REALM_ID:
            return listed
        ok = await self.verified(session, realm_id)
        return [d for d in listed if d in ok]

    # ---- checking ----

    async def _proved(self, domain: str, token: str) -> bool:
        records = await self._txt(self.record_name(domain))
        wanted = self.record_value(token)
        return any(r.strip().strip('"') == wanted for r in records)

    async def verify(
        self,
        session: AsyncSession,
        realm_id: uuid.UUID,
        domain: str,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> dict[str, Any]:
        """Look for the record now. Raises `domain_not_verified` (409) if it is not there yet and
        `dns_unavailable` (503) when the lookup could not be made."""
        domain = clean_domain(domain)
        listed = await self.listed(session, realm_id)
        if domain not in listed:
            raise AuthError("not_found", status=404)
        # SRV-071: each call is a DNS lookup, so a domain gets a few tries a minute
        tries = await self.q.stores.throttle.hit(
            session,
            f"domain-verify:{realm_id.hex}:" + self.q.keyed.hash(domain),
            window=VERIFY_WINDOW,
            now=self.q.clock(),
        )
        if tries > VERIFY_TRIES:
            await session.commit()
            raise AuthError("rate_limited", status=429, retry_after=VERIFY_WINDOW)
        await self.track(session, realm_id, [domain])
        row = (
            await session.execute(
                select(PoolDomain).where(
                    PoolDomain.realm_id == realm_id, PoolDomain.domain == domain
                )
            )
        ).scalar_one()
        try:
            proved = await self._proved(domain, row.token)
        except DnsError:
            await session.commit()
            raise AuthError("dns_unavailable", status=503) from None
        now = self.q.clock()
        row.checked_at = now
        if not proved:
            await session.commit()
            raise Conflict("domain_not_verified")
        if row.verified_at is None:
            row.verified_at = now
            self.q.audit.write(
                session,
                Events.DOMAIN_VERIFIED,
                actor=actor,
                ctx=ctx,
                realm_id=realm_id,
                target_type="domain",
                target_id=domain,
            )
        await session.commit()
        return next(d for d in await self.status(session, realm_id) if d["domain"] == domain)

    async def recheck(self, session: AsyncSession) -> int:
        """Look again at verified domains not checked for `domain_recheck_hours`. A domain whose
        record is gone becomes "not verified" and the pool's log says so. A lookup that fails
        changes nothing. Returns how many stopped being verified."""
        q = self.q
        now = q.clock()
        before = now - timedelta(hours=q.config.domain_recheck_hours)
        rows = (
            (
                await session.execute(
                    select(PoolDomain).where(
                        PoolDomain.verified_at.is_not(None),
                        (PoolDomain.checked_at.is_(None)) | (PoolDomain.checked_at < before),
                    )
                )
            )
            .scalars()
            .all()
        )
        lost = 0
        listed_by_realm: dict[uuid.UUID, dict[str, list[str]]] = {}
        for row in rows:
            if row.realm_id not in listed_by_realm:
                listed_by_realm[row.realm_id] = await self.listed(session, row.realm_id)
            if row.domain not in listed_by_realm[row.realm_id]:
                # no list names it any more: stop rechecking it, and a re-add starts afresh
                await session.delete(row)
                continue
            try:
                proved = await self._proved(row.domain, row.token)
            except DnsError:
                continue
            row.checked_at = now
            if not proved:
                row.verified_at = None
                lost += 1
                q.audit.write(
                    session,
                    Events.DOMAIN_UNVERIFIED,
                    actor=NO_ACTOR,
                    ctx=NO_CONTEXT,
                    realm_id=row.realm_id,
                    outcome="failure",
                    target_type="domain",
                    target_id=row.domain,
                    details={"reason": "record_missing"},
                )
            await session.commit()  # one slow lookup must not hold up what was already learned
        await session.commit()
        return lost
