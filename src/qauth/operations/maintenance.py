# SPDX-License-Identifier: Apache-2.0
"""The housekeeping job: what `qauth maintenance` and the server's background loop both run."""

from __future__ import annotations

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


async def _purge_known_addresses(session: AsyncSession, cutoff: datetime) -> int:
    total = 0
    while True:
        keys = (
            select(KnownAddress.user_id, KnownAddress.ip_hash)
            .where(KnownAddress.last_success < cutoff)
            .limit(BATCH)
        )
        result = await session.execute(
            delete(KnownAddress).where(
                tuple_(KnownAddress.user_id, KnownAddress.ip_hash).in_(keys)
            )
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
    several instances at once."""
    cfg, now = q.config, q.clock()
    removed = {
        "audit_rows": await q.audit_retention.purge(session),
        "expired_marks": await DbEphemeralStore().purge(session, now),
    }
    removed["expired_refresh_tokens"] = await delete_batched(
        session, RefreshToken, RefreshToken.id, RefreshToken.expires_at <= now
    )
    # the longest window in use is the hourly password-reset counter
    idle = max(cfg.login_window, cfg.lockout_seconds, 3600) * 2
    removed["idle_throttle_counters"] = await DbThrottleStore().purge(session, now, idle)
    # KnownAddress has a two-column key, so it is deleted by the one the batch helper can use
    removed["stale_known_addresses"] = await _purge_known_addresses(
        session, now - timedelta(days=cfg.known_address_days)
    )
    removed["stale_known_devices"] = await _purge_known_signals(
        session, now - timedelta(days=cfg.known_address_days)
    )
    removed["sent_messages"] = await q.email.purge(session, q.config.expired_retention_days)
    removed["expired_oidc_refresh_tokens"] = await delete_batched(
        session, OidcRefreshToken, OidcRefreshToken.id, OidcRefreshToken.expires_at <= now
    )
    # what has been dead for a while: sessions (their refresh tokens and grants go with them),
    # email tokens, API tokens and invitations (their redemptions go with them)
    old = now - timedelta(days=cfg.expired_retention_days)
    removed["dead_sessions"] = await delete_batched(
        session,
        AuthSession,
        AuthSession.id,
        or_(
            AuthSession.revoked_at < old,
            AuthSession.expires_at < old,
            AuthSession.last_seen_at < old - timedelta(seconds=cfg.idle_timeout),
        ),
    )
    removed["spent_email_tokens"] = await delete_batched(
        session,
        EmailToken,
        EmailToken.id,
        or_(EmailToken.expires_at < old, EmailToken.used_at < old),
    )
    removed["dead_api_tokens"] = await delete_batched(
        session,
        ApiToken,
        ApiToken.id,
        or_(ApiToken.expires_at < old, ApiToken.revoked_at < old),
    )
    removed["old_invitations"] = await delete_batched(
        session,
        Invitation,
        Invitation.id,
        or_(
            Invitation.expires_at < old,
            Invitation.revoked_at < old,
            and_(Invitation.uses >= Invitation.max_uses, Invitation.created_at < old),
        ),
    )
    removed["revoked_scim_tokens"] = await delete_batched(
        session, ScimToken, ScimToken.id, ScimToken.revoked_at < old
    )
    removed["app_events"] = await q.app_events.purge(session, q.config.expired_retention_days)
    removed["unverified_accounts"] = await _purge_unverified_accounts(q, session)
    removed["erased_queued_pool_people"] = await q.oidc.erase_queued_pools(session)  # SRV-119
    removed.update(await q.key_rotation.run_due(session))
    # a retired key is never loaded again: keys retired before the secret was dropped on retire
    # (SEC-391) lose it here
    blanked = await session.execute(
        update(SigningKey)
        .where(SigningKey.retired_at.is_not(None), SigningKey.private_enc != "")
        .values(private_enc="")
    )
    removed["retired_key_secrets"] = int(blanked.rowcount or 0)  # type: ignore[attr-defined]
    await session.commit()
    return removed
