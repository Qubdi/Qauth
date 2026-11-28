# SPDX-License-Identifier: Apache-2.0
"""The housekeeping job: what `qauth maintenance` and the server's background loop both run."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import and_, delete, or_, select, tuple_, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import Actor
from ..batching import BATCH, delete_batched
from ..models import (
    ApiToken,
    AuthSession,
    EmailToken,
    IdempotencyKey,
    Invitation,
    KnownAddress,
    KnownSignal,
    OidcRefreshToken,
    RefreshToken,
    ScimToken,
    SigningKey,
    User,
)
from ..stores.db import DbEphemeralStore, DbThrottleStore

if TYPE_CHECKING:
    from ..app import Qauth

log = logging.getLogger(__name__)


async def _purge_known_addresses(session: AsyncSession, cutoff: datetime) -> int:
    total = 0
    while True:
        keys = (
            select(KnownAddress.user_id, KnownAddress.ip_hash)
            .where(KnownAddress.last_success < cutoff)
            .limit(BATCH)
        )
        result = await session.execute(
            delete(KnownAddress).where(tuple_(KnownAddress.user_id, KnownAddress.ip_hash).in_(keys))
        )
        removed = int(result.rowcount or 0)  # type: ignore[attr-defined]
        await session.commit()
        total += removed
        if removed < BATCH:
            return total


async def _purge_known_signals(session: AsyncSession, cutoff: datetime) -> int:
    total = 0
    while True:
        keys = (
            select(KnownSignal.user_id, KnownSignal.kind, KnownSignal.value_hash)
            .where(KnownSignal.last_success < cutoff)
            .limit(BATCH)
        )
        result = await session.execute(
            delete(KnownSignal).where(
                tuple_(KnownSignal.user_id, KnownSignal.kind, KnownSignal.value_hash).in_(keys)
            )
        )
        removed = int(result.rowcount or 0)  # type: ignore[attr-defined]
        await session.commit()
        total += removed
        if removed < BATCH:
            return total


UNVERIFIED_BATCH = 100


async def _purge_unverified_accounts(q: Qauth, session: AsyncSession) -> int:
    """PRIV-301: with `unverified_account_days` set, erase accounts that registered themselves,
    never verified their address and never signed in, once they are that old. Through the normal
    erasure (audit anonymised, mail and invitations for the address removed). A hundred per run."""
    days = q.config.unverified_account_days
    if days is None:
        return 0
    ids = list(
        (
            await session.execute(
                select(User.id)
                .where(
                    User.self_registered.is_(True),
                    User.email_verified.is_(False),
                    User.last_login_at.is_(None),
                    User.is_admin.is_(False),
                    User.created_at < q.clock() - timedelta(days=days),
                )
                .limit(UNVERIFIED_BATCH)
            )
        ).scalars()
    )
    for user_id in ids:
        await q.privacy.delete_user(session, user_id, actor=Actor("system", "maintenance", ""))
    return len(ids)


async def run_maintenance(q: Qauth, session: AsyncSession) -> dict[str, int]:
    """Remove what has outlived its purpose. Never touches accounts. Safe to run often, and from
    several instances at once. Each step runs on its own (SRV-099): one that fails is logged and
    reported as `failed:<step>` = 1, and the steps after it, key rotation included, still run."""
    cfg, now = q.config, q.clock()
    removed: dict[str, int] = {}
    old = now - timedelta(days=cfg.expired_retention_days)

    async def step(name: str, work: Callable[[], Awaitable[int | dict[str, int]]]) -> None:
        try:
            result = await work()
            await session.commit()
        except Exception:
            log.exception("maintenance step %s failed", name)
            await session.rollback()
            removed[f"failed:{name}"] = 1
            return
        if isinstance(result, dict):
            removed.update(result)
        else:
            removed[name] = result

    await step("audit_rows", lambda: q.audit_retention.purge(session))
    await step("audit_partitions", lambda: q.audit_partitions.maintain(session))  # DB-073
    await step(  # API-328
        "idempotency_keys",
        lambda: delete_batched(
            session, IdempotencyKey, IdempotencyKey.id, IdempotencyKey.expires_at <= now
        ),
    )
    await step("expired_marks", lambda: DbEphemeralStore().purge(session, now))
    await step(
        "expired_refresh_tokens",
        lambda: delete_batched(
            session, RefreshToken, RefreshToken.id, RefreshToken.expires_at <= now
        ),
    )
    # the longest window in use is the hourly password-reset counter
    idle = max(cfg.login_window, cfg.lockout_seconds, 3600) * 2
    await step("idle_throttle_counters", lambda: DbThrottleStore().purge(session, now, idle))
    # KnownAddress has a two-column key, so it is deleted by the one the batch helper can use
    await step(
        "stale_known_addresses",
        lambda: _purge_known_addresses(session, now - timedelta(days=cfg.known_address_days)),
    )
    await step(
        "stale_known_devices",
        lambda: _purge_known_signals(session, now - timedelta(days=cfg.known_address_days)),
    )
    await step("sent_messages", lambda: q.email.purge(session, q.config.expired_retention_days))
    await step(
        "expired_oidc_refresh_tokens",
        lambda: delete_batched(
            session, OidcRefreshToken, OidcRefreshToken.id, OidcRefreshToken.expires_at <= now
        ),
    )
    # what has been dead for a while: sessions (their refresh tokens and grants go with them),
    # email tokens, API tokens and invitations (their redemptions go with them)
    await step(
        "dead_sessions",
        lambda: delete_batched(
            session,
            AuthSession,
            AuthSession.id,
            or_(
                AuthSession.revoked_at < old,
                AuthSession.expires_at < old,
                AuthSession.last_seen_at < old - timedelta(seconds=cfg.idle_timeout),
            ),
        ),
    )
    await step(
        "spent_email_tokens",
        lambda: delete_batched(
            session,
            EmailToken,
            EmailToken.id,
            or_(EmailToken.expires_at < old, EmailToken.used_at < old),
        ),
    )
    await step(
        "dead_api_tokens",
        lambda: delete_batched(
            session,
            ApiToken,
            ApiToken.id,
            or_(ApiToken.expires_at < old, ApiToken.revoked_at < old),
        ),
    )
    await step(
        "old_invitations",
        lambda: delete_batched(
            session,
            Invitation,
            Invitation.id,
            or_(
                Invitation.expires_at < old,
                Invitation.revoked_at < old,
                and_(Invitation.uses >= Invitation.max_uses, Invitation.created_at < old),
            ),
        ),
    )
    await step(
        "revoked_scim_tokens",
        lambda: delete_batched(session, ScimToken, ScimToken.id, ScimToken.revoked_at < old),
    )
    await step("app_events", lambda: q.app_events.purge(session, q.config.expired_retention_days))
    await step("unverified_accounts", lambda: _purge_unverified_accounts(q, session))
    await step(
        "pending_anonymisations", lambda: q.privacy.retry_pending_anonymisation(session)
    )  # PRIV-016
    await step("erased_queued_pool_people", lambda: q.oidc.erase_queued_pools(session))  # SRV-119
    await step("key_rotation", lambda: q.key_rotation.run_due(session))

    async def blank_retired() -> int:
        # a retired key is never loaded again: keys retired before the secret was dropped on
        # retire (SEC-391) lose it here
        blanked = await session.execute(
            update(SigningKey)
            .where(SigningKey.retired_at.is_not(None), SigningKey.private_enc != "")
            .values(private_enc="")
        )
        return int(blanked.rowcount or 0)  # type: ignore[attr-defined]

    await step("retired_key_secrets", blank_retired)
    return removed
