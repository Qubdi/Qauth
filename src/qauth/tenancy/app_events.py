# SPDX-License-Identifier: Apache-2.0
"""Telling an app about the people of its pool: created, disabled, enabled, deleted.

An app that keeps its own data about a person (roles, settings, files keyed on `sub`) needs to know
when that person is created, can no longer sign in, or is gone. It registers a `lifecycle_uri`; each
change is written to an outbox in the same transaction as the change itself, and delivered from
there with retries, in order for one app.

The message is a signed Security Event Token (RFC 8417), pushed the way RFC 8935 describes: the
body is the token, `Content-Type: application/secevent+jwt`, and any 2xx answer means "received".
The token is signed with the pool's own key (`GET /auth/jwks/{realm_id}`), its `aud` is the app's
client id and its `iss` is the pool's issuer, exactly as for ID tokens.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import and_, exists, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from ..batching import delete_batched
from ..errors import AuthError
from ..models import INSTANCE_REALM_ID, AppEvent, OidcClient, User
from ..operations.sinks import (
    HostLookupFailed,
    ensure_public_host,
    pin_address,
    post_capped,
    validate_webhook_url,
)

if TYPE_CHECKING:
    from ..app import Qauth

log = logging.getLogger(__name__)

EVENT_URIS = {
    "user.created": "urn:qauth:events:user-created",
    "user.disabled": "urn:qauth:events:user-disabled",
    "user.enabled": "urn:qauth:events:user-enabled",
    "user.deleted": "urn:qauth:events:user-deleted",
}
BACKOFF = (60, 300, 1800, 7200, 43200, 86400, 86400)  # seconds after each failed attempt
MAX_ATTEMPTS = len(BACKOFF) + 1
SEND_TIMEOUT = 10.0
TOKEN_TTL = 600  # seconds an event token is good for, counted from the delivery attempt
# the app refused the event itself: do not retry. 401, 403 and 404 are not here (SRV-088): they usually
# mean a misconfigured or moving endpoint, which an administrator fixes while the event waits
PERMANENT = frozenset({400, 405, 410, 413, 422})
WAIT_FOR_APP = 7 * 86400  # an event for a disabled app waits this long, then is dropped


async def check_uri(q: Qauth, uri: str) -> str:
    """The address an app gets its events at: https (http only where private addresses are allowed),
    and never on the private network."""
    try:
        validate_webhook_url(uri, allow_private=q.config.allow_private_webhooks)
        await ensure_public_host(
            urlsplit(uri).hostname or "", allow_private=q.config.allow_private_webhooks
        )
    except AuthError:
        raise AuthError("invalid_lifecycle_uri", status=422) from None
    return uri


class AppEvents:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def enqueue(
        self,
        session: AsyncSession,
        user: User,
        event: str,
        *,
        only_client: str | None = None,
        **data: Any,
    ) -> int:
        """Queue `event` about `user` for every app of the user's pool that wants them. Adds rows to
        the caller's transaction (no commit). Returns how many apps will be told.

        PRIV-010: `user.created` carries the person's address and name. An app that shares its pool
        with others (a group) and that only its members may open hears about a new person once they
        are one of its members (adding a member queues it, see ProjectService.add_member), not about
        every person of the group. An app with a pool of its own is told about all of its people, as
        before. `only_client` limits the event to one app."""
        if event not in EVENT_URIS or user.realm_id == INSTANCE_REALM_ID:
            return 0  # QAuth's own people have no apps to tell
        found = (
            await session.execute(
                select(OidcClient).where(
                    OidcClient.realm_id == user.realm_id,
                    OidcClient.enabled.is_(True),
                    OidcClient.lifecycle_uri.is_not(None),
                )
            )
        ).scalars()
        clients = []
        for client in found:
            if only_client is not None and client.client_id != only_client:
                continue
            if (
                event == "user.created"
                and await self.q.projects._in_group(session, client)
                and await self.q.projects.members_only(session, client)
                and not await self.q.projects.is_member(session, user.id, client.client_id)
            ):
                continue
            clients.append(client.client_id)
        now = self.q.clock()
        for client_id in clients:
            session.add(
                AppEvent(
                    client_id=client_id,
                    realm_id=user.realm_id,
                    event=event,
                    user_id=user.id,
                    data=data,
                    next_attempt_at=now,
                    created_at=now,
                )
            )
        return len(clients)

    def _token(self, ring: Any, row: AppEvent) -> str:
        """`iat` is when the change happened; `exp` is a short time after *this delivery* (a retry
        gets a fresh token), so a captured token cannot be replayed at the app later (SEC-177).
        `seq` orders the events about one person: it grows with the time of the change (in
        microseconds), so an app can drop an event older than one it has applied. `jti` is unique,
        for an app that wants to drop duplicates."""
        issuer = self.q.oidc.issuer_for(self.q.oidc_issuer, row.realm_id)
        subject = {"format": "iss_sub", "iss": issuer, "sub": str(row.user_id)}
        return self.q.oidc._sign(
            ring,
            {
                "iss": issuer,
                "aud": row.client_id,
                "iat": int(row.created_at.timestamp()),
                "exp": int(self.q.clock().timestamp()) + TOKEN_TTL,
                "jti": row.id.hex,
                "events": {
                    EVENT_URIS[row.event]: {
                        "subject": subject,
                        "seq": int(row.created_at.timestamp() * 1_000_000),
                        **row.data,
                    }
                },
            },
        )

    async def deliver(self, session: AsyncSession, limit: int = 50) -> tuple[int, int]:
        """Send what is due. Returns (delivered, failed this pass). Events of one app go in the order
        they happened: one that is waiting to be retried holds back the ones after it."""
        q, now = self.q, self.q.clock()
        await session.execute(  # a delivery that was cut off (a crash) is tried again
            update(AppEvent)
            .where(AppEvent.status == "sending", AppEvent.next_attempt_at <= now)
            .values(status="pending")
        )
        await session.commit()
        earlier = aliased(AppEvent)
        delivered = failed = 0
        for _ in range(limit):
            now = q.clock()
            row = (
                await session.execute(
                    select(AppEvent)
                    .where(
                        AppEvent.status == "pending",
                        AppEvent.next_attempt_at <= now,
                        ~exists().where(
                            and_(
                                earlier.client_id == AppEvent.client_id,
                                earlier.status.in_(("pending", "sending")),
                                earlier.created_at < AppEvent.created_at,
                            )
                        ),
                    )
                    .order_by(AppEvent.created_at)
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
            ).scalar_one_or_none()
            if row is None:
                break
            client = await q.oidc._client(session, row.client_id)
            if client is None or now - row.created_at > timedelta(seconds=WAIT_FOR_APP):
                row.status, row.last_error = "failed", "the app no longer takes events"
                failed += 1
                await session.commit()
                continue
            if not client.enabled or not client.lifecycle_uri:
                # SRV-088: switched off or no address for now: keep the event and look again later
                row.next_attempt_at = now + timedelta(hours=1)
                row.last_error = "the app is switched off or has no event address"
                await session.commit()
                continue
            row_id, uri = row.id, client.lifecycle_uri
            token = self._token(await q.keys.ring(session, row.realm_id), row)
            row.status = "sending"
            row.next_attempt_at = now + timedelta(seconds=SEND_TIMEOUT * 3)
            await session.commit()  # no row lock is held while the app answers
            error, permanent = await self._post(uri, token)
            row = await session.get(AppEvent, row_id, populate_existing=True)
            if row is None:
                continue
            if error is None:
                row.status, row.delivered_at, row.last_error = "done", q.clock(), ""
                delivered += 1
            else:
                row.attempts += 1
                row.last_error = error[:300]
                failed += 1
                if permanent or row.attempts >= MAX_ATTEMPTS:
                    row.status = "failed"
                else:
                    row.status = "pending"
                    row.next_attempt_at = q.clock() + timedelta(
                        seconds=BACKOFF[min(row.attempts, len(BACKOFF)) - 1]
                    )
            await session.commit()
        return delivered, failed

    async def _post(self, uri: str, token: str) -> tuple[str | None, bool]:
        """(error text or None, whether the failure is final)."""
        try:
            addresses = await ensure_public_host(
                urlsplit(uri).hostname or "", allow_private=self.q.config.allow_private_webhooks
            )
            target, headers, extensions = uri, {}, {}
            if not self.q.oidc_http:  # an injected client is the caller's own transport
                target, headers, extensions = pin_address(uri, addresses)
            client = (
                self.q.oidc_http()
                if self.q.oidc_http
                else httpx.AsyncClient(timeout=SEND_TIMEOUT, follow_redirects=False)
            )
            try:
                status = await post_capped(
                    client,
                    target,
                    content=token,
                    headers={
                        **headers,
                        "Content-Type": "application/secevent+jwt",
                        "Accept": "application/json",
                    },
                    timeout=SEND_TIMEOUT,  # in all, and at most 64 KiB of the answer is read (SEC-176)
                    follow_redirects=False,
                    extensions=extensions,
                )
            finally:
                await client.aclose()
        except HostLookupFailed:
            return "DNS lookup failed", False  # SRV-098: a blip, tried again later
        except AuthError:
            return "address not allowed", True
        except Exception as exc:  # noqa: BLE001  (an app that is down is retried, never fatal)
            return f"{type(exc).__name__}", False
        if 200 <= status < 300:
            return None, False
        return f"HTTP {status}", status in PERMANENT

    async def stats(self, session: AsyncSession, client_id: str) -> dict[str, int]:
        from sqlalchemy import func

        rows = await session.execute(
            select(AppEvent.status, func.count())
            .where(AppEvent.client_id == client_id)
            .group_by(AppEvent.status)
        )
        return dict(rows.all())  # type: ignore[arg-type]

    async def purge(self, session: AsyncSession, keep_days: int = 30) -> int:
        cutoff: datetime = self.q.clock() - timedelta(days=keep_days)
        return await delete_batched(
            session,
            AppEvent,
            AppEvent.id,
            AppEvent.status.in_(("done", "failed")),
            AppEvent.created_at < cutoff,
        )

