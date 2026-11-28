# SPDX-License-Identifier: Apache-2.0
"""Send the audit log to other systems (a webhook, syslog) with at-least-once, in-order delivery.

The audit table is the single source. Each sink keeps a cursor (`qauth_sink_state.last_id`) that
only moves forward after a successful delivery, so a failing sink never loses events and never
blocks the others. A receiver may see an event twice after a failure: de-duplicate on `id`.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import socket
import ssl
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

import httpx
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError
from ..models import INSTANCE_REALM_ID, AuditLog, InstanceSetting, SinkErasureNotice, SinkState
from ..stores.db import DbEphemeralStore
from ..upsert import insert_if_absent

log = logging.getLogger(__name__)

if TYPE_CHECKING:
    from ..app import Qauth

log = logging.getLogger(__name__)
WEBHOOK_SETTING = "audit_webhook"
WEBHOOK_SINK = "webhook"


def row_to_dict(row: AuditLog) -> dict[str, Any]:
    return {
        "id": row.id,
        "occurred_at": row.occurred_at.isoformat(),
        "event": row.event,
        "outcome": row.outcome,
        "product": row.product,
        "scope_type": row.scope_type,
        "scope_id": row.scope_id,
        "actor_type": row.actor_type,
        "actor_id": row.actor_id,
        "actor_email": row.actor_email,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "ip": row.ip,
        "user_agent": row.user_agent,
        "request_id": row.request_id,
        "details": row.details,
    }


def failure_text(exc: Exception) -> str:
    """Describe a delivery failure without echoing text that may hold the webhook URL (httpx
    puts the full URL in its messages): the class name and, for an HTTP answer, the status."""
    if isinstance(exc, httpx.HTTPStatusError):
        return f"{type(exc).__name__}: status {exc.response.status_code}"
    if isinstance(exc, (AuthError, RuntimeError)) and not isinstance(exc, httpx.HTTPError):
        return str(exc)[:200]
    return type(exc).__name__


class AuditSink(Protocol):
    name: str

    async def send(self, events: list[dict[str, Any]]) -> None:
        """Deliver the batch or raise (the batch is then retried later)."""


class HostLookupFailed(AuthError):
    """The name could not be looked up right now (SRV-098). Same answer as a refused address for
    whoever saves a URL, but a delivery treats it as a hiccup to retry, not a final refusal."""

    def __init__(self) -> None:
        super().__init__("webhook_url_not_allowed", status=422)


async def ensure_public_host(host: str, *, allow_private: bool = False) -> list[str]:
    """Refuse addresses on the private network, so a webhook cannot be used to reach internal
    services (SSRF). Checked when the webhook is saved and again before every delivery.

    Returns the addresses a name resolved to (empty for an address literal or when private
    addresses are allowed), so the caller can connect to the address it just checked."""
    if allow_private:
        return []
    bad = AuthError("webhook_url_not_allowed", status=422)
    if not host or host.lower() in {"localhost", "localhost.localdomain"}:
        raise bad
    resolved: list[str] = []
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, None)
        except OSError as exc:
            raise HostLookupFailed() from exc
        addresses = [ipaddress.ip_address(info[4][0]) for info in infos]
        resolved = [str(a) for a in addresses]
    if not addresses or not all(a.is_global for a in addresses):
        raise bad
    return resolved


MAX_REPLY_BYTES = 65536  # how much of an answer from a receiver is ever read


async def post_capped(
    client: httpx.AsyncClient,
    url: str,
    *,
    timeout: float,
    max_bytes: int = MAX_REPLY_BYTES,
    **kwargs: Any,
) -> int:
    """POST and return the status, reading at most `max_bytes` of the answer and giving up when
    `timeout` seconds have passed in all (SEC-176: a receiver that trickles a huge body, or never
    finishes, must not hold a worker or fill memory). The answer's body is discarded."""

    async def run() -> int:
        async with client.stream("POST", url, timeout=timeout, **kwargs) as response:
            read = 0
            async for chunk in response.aiter_bytes():
                read += len(chunk)
                if read > max_bytes:
                    break  # enough: the status is what matters
            return response.status_code

    return await asyncio.wait_for(run(), timeout=timeout)


def pin_address(url: str, addresses: list[str]) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Rewrite `url` to connect to an address that was already checked (so a second DNS answer
    cannot point somewhere else), keeping the original name for the Host header and TLS."""
    if not addresses:
        return url, {}, {}
    parsed = httpx.URL(url)
    host = parsed.host
    netloc = host if parsed.port is None else f"{host}:{parsed.port}"
    pinned = str(parsed.copy_with(host=addresses[0]))
    return pinned, {"Host": netloc}, {"sni_hostname": host}


def validate_webhook_url(url: str, *, allow_private: bool = False) -> str:
    parts = urlsplit(url)
    allowed = ("https", "http") if allow_private else ("https",)
    if parts.scheme not in allowed or not parts.hostname or parts.username:
        raise AuthError("webhook_url_not_allowed", status=422)
    return url


class WebhookSink:
    """POSTs `{"events": [...]}` as JSON, signed: `X-Qauth-Signature: sha256=<hmac of the body>`.
    `X-Qauth-Timestamp` and `X-Qauth-Signature-Timed` (hmac of `<timestamp>.<delivery id>.<body>`)
    let a receiver reject replays: check the timestamp is recent and the delivery id is new."""

    def __init__(
        self,
        url: str,
        secret: str,
        *,
        name: str = WEBHOOK_SINK,
        client: httpx.AsyncClient | None = None,
        allow_private: bool = False,
        timeout: float = 10.0,
    ) -> None:
        self.name, self._secret = name, secret
        self.url = validate_webhook_url(url, allow_private=allow_private)
        self._client, self._allow_private, self._timeout = client, allow_private, timeout

    @staticmethod
    def sign(secret: str, body: bytes) -> str:
        return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    @staticmethod
    def sign_timed(secret: str, body: bytes, timestamp: str, delivery: str) -> str:
        message = f"{timestamp}.{delivery}.".encode() + body
        return "sha256=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()

    async def send(self, events: list[dict[str, Any]]) -> None:
        host = urlsplit(self.url).hostname or ""
        addresses = await ensure_public_host(host, allow_private=self._allow_private)
        body = json.dumps({"events": events}, separators=(",", ":")).encode()
        delivery, timestamp = uuid.uuid4().hex, str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "X-Qauth-Signature": self.sign(self._secret, body),
            "X-Qauth-Delivery": delivery,
            "X-Qauth-Timestamp": timestamp,
            "X-Qauth-Signature-Timed": self.sign_timed(self._secret, body, timestamp, delivery),
        }
        client = self._client or httpx.AsyncClient()
        # SRV-094: a dual-stack host has several checked addresses; when one cannot be reached,
        # try the next (an injected client is the caller's own transport and is used as is)
        attempts = [addresses[i:] for i in range(len(addresses))] or [[]]
        if self._client is not None:
            attempts = [[]]
        try:
            for n, remaining in enumerate(attempts):
                url, extra_headers, extensions = self.url, {}, {}
                if self._client is None:
                    url, extra_headers, extensions = pin_address(self.url, remaining)
                try:
                    # redirects are not followed: a 302 could point at an internal address.
                    # SRV-371: at most 64 KiB of the answer is read, and `timeout` is a total deadline
                    status = await post_capped(
                        client,
                        url,
                        content=body,
                        headers={**headers, **extra_headers},
                        timeout=self._timeout,
                        follow_redirects=False,
                        extensions=extensions,
                    )
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    if n == len(attempts) - 1:
                        raise
                    continue
                if not 200 <= status < 300:
                    raise httpx.HTTPStatusError(
                        f"HTTP {status}",
                        request=httpx.Request("POST", self.url),
                        response=httpx.Response(status),
                    )
                break
        finally:
            if self._client is None:
                await client.aclose()


UDP_MAX_LINE = 60000


class SyslogSink:
    """RFC 5424 lines over TCP (octet-counted, the default: a send that fails is retried, so the
    cursor only moves once the receiver took the lines) or UDP (no acknowledgement: a line may be
    lost without anyone knowing; use it only where the receiver is on the same network)."""

    def __init__(
        self,
        host: str,
        port: int = 514,
        *,
        protocol: str = "tcp",  # SRV-108: UDP has no ack, so it is opt-in
        facility: int = 13,
        hostname: str | None = None,
        name: str = "syslog",
        tls: bool | ssl.SSLContext = False,  # PRIV-309: TCP only; True uses the system trust store
    ) -> None:
        if protocol not in ("tcp", "udp"):
            raise ValueError("protocol must be 'tcp' or 'udp'")
        if tls and protocol != "tcp":
            raise ValueError("TLS needs protocol 'tcp'")
        self._tls = tls
        self.name, self.host, self.port, self.protocol = name, host, port, protocol
        self.facility, self.hostname = facility, hostname or socket.gethostname()

    def format(self, event: dict[str, Any]) -> str:
        severity = 4 if event["outcome"] == "failure" else 6  # warning / informational
        pri = self.facility * 8 + severity
        payload = json.dumps(event, separators=(",", ":"))
        return (
            f"<{pri}>1 {event['occurred_at']} {self.hostname} qauth - {event['event']} - {payload}"
        )

    def _udp_line(self, event: dict[str, Any]) -> str:
        """A datagram holds about 64 KB. A longer event keeps its fields but loses `details`,
        and says so inside the line, instead of being cut in the middle of the JSON (SRV-108)."""
        line = self.format(event)
        if len(line.encode()) <= UDP_MAX_LINE:
            return line
        log.warning("syslog event %s too long for UDP: details dropped", event.get("id"))
        slim = {**event, "details": {"truncated": True, "original_bytes": len(line.encode())}}
        return self.format(slim)[: UDP_MAX_LINE // 2 * 2]

    def _send_blocking(self, lines: list[str]) -> None:
        if self.protocol == "udp":
            family, _, _, _, addr = socket.getaddrinfo(
                self.host, self.port, type=socket.SOCK_DGRAM
            )[0]
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                for line in lines:
                    sock.sendto(line.encode()[:UDP_MAX_LINE], addr)
            return
        with socket.create_connection((self.host, self.port), timeout=10) as raw:
            sock: socket.socket = raw
            if self._tls:
                context = (
                    self._tls
                    if isinstance(self._tls, ssl.SSLContext)
                    else ssl.create_default_context()
                )
                sock = context.wrap_socket(raw, server_hostname=self.host)
            with sock:
                for line in lines:
                    data = line.encode()
                    sock.sendall(f"{len(data)} ".encode() + data)

    async def send(self, events: list[dict[str, Any]]) -> None:
        make = self._udp_line if self.protocol == "udp" else self.format
        await asyncio.to_thread(self._send_blocking, [make(e) for e in events])


class MemorySink:
    def __init__(self, name: str = "memory") -> None:
        self.name = name
        self.received: list[dict[str, Any]] = []
        self.fail = False

    async def send(self, events: list[dict[str, Any]]) -> None:
        if self.fail:
            raise RuntimeError("sink is down")
        self.received.extend(events)


SINK_BACKOFF_BASE = 5  # seconds; doubles per consecutive failure after the first
SINK_BACKOFF_MAX = 300
ERASURE_NOTICE_MAX_ATTEMPTS = 30  # PRIV-303: then given up (logged), whichever comes first
ERASURE_NOTICE_MAX_AGE = timedelta(days=7)
ERASURE_NOTICE_BACKOFF_BASE = 60  # seconds; doubles per attempt
ERASURE_NOTICE_BACKOFF_MAX = 3600
SINK_LEASE_SECONDS = 120  # a crashed copy's claim on a sink ends after this long
_LEASES = DbEphemeralStore()  # in the database whatever the configured stores: copies share it


@dataclass
class DeliveryResult:
    delivered: int = 0
    error: str = ""


class AuditSinks:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self._sinks: list[AuditSink] = []
        # SRV-037: per sink, (consecutive failures, retry not before). In memory only (no schema
        # change): a restart simply retries at once. The first failure is retried on the next
        # pass as before; from the second on the wait doubles, capped. Events are never dropped.
        self._backoff: dict[str, tuple[int, datetime]] = {}

    def add(self, sink: AuditSink) -> None:
        """Register a sink in code (a webhook can also be configured by an admin)."""
        self._sinks.append(sink)

    # ---- the admin-configured webhook ----

    async def webhook_settings(self, session: AsyncSession) -> dict[str, Any]:
        row = await session.get(InstanceSetting, WEBHOOK_SETTING)
        value = dict(row.value) if row else {}
        return {
            "url": value.get("url"),
            "enabled": bool(value.get("enabled")),
            "secret_set": bool(value.get("secret_enc")),
        }

    async def configure_webhook(
        self,
        session: AsyncSession,
        *,
        url: str,
        secret: str | None = None,
        enabled: bool = True,
        replay_history: bool = False,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Save the webhook. PRIV-017: a webhook that has never delivered starts at the end of the
        log, so a new receiver (a URL typed in, a mistake) does not get the whole retained history,
        with its addresses and IPs. `replay_history=True` asks for that history on purpose."""
        allow_private = self.q.config.allow_private_webhooks
        validate_webhook_url(url, allow_private=allow_private)
        await ensure_public_host(urlsplit(url).hostname or "", allow_private=allow_private)
        row = await session.get(InstanceSetting, WEBHOOK_SETTING)
        previous = dict(row.value) if row else {}
        secret_enc = self.q.box.encrypt(secret) if secret else previous.get("secret_enc", "")
        if not secret_enc:
            raise AuthError("webhook_secret_required", status=422)
        value = {"url": url, "secret_enc": secret_enc, "enabled": enabled}
        if row is None:
            session.add(InstanceSetting(key=WEBHOOK_SETTING, value=value))
        else:
            row.value = value
        if not replay_history and await session.get(SinkState, WEBHOOK_SINK) is None:
            end = (await session.execute(select(func.max(AuditLog.id)))).scalar() or 0
            try:
                async with session.begin_nested():
                    session.add(
                        SinkState(name=WEBHOOK_SINK, last_id=end, updated_at=self.q.clock())
                    )
            except IntegrityError:
                pass  # another request made it first
        self.q.audit.write(
            session,
            Events.SINK_SETTINGS,
            actor=actor,
            ctx=ctx,
            details={
                "sink": WEBHOOK_SINK,
                "host": urlsplit(url).hostname,  # the full URL may carry a token
                "enabled": enabled,
                "replay_history": replay_history,
            },
        )
        await session.commit()

    async def remove_webhook(
        self, session: AsyncSession, *, actor: Actor = NO_ACTOR, ctx: RequestContext = NO_CONTEXT
    ) -> None:
        row = await session.get(InstanceSetting, WEBHOOK_SETTING)
        if row is not None:
            await session.delete(row)
            # forget the cursor too, or its lag would grow forever in the metrics
            await session.execute(delete(SinkState).where(SinkState.name == WEBHOOK_SINK))
            self.q.audit.write(
                session,
                Events.SINK_SETTINGS,
                actor=actor,
                ctx=ctx,
                details={"sink": WEBHOOK_SINK, "removed": True},
            )
        await session.commit()

    async def _configured(self, session: AsyncSession) -> list[AuditSink]:
        sinks = list(self._sinks)
        row = await session.get(InstanceSetting, WEBHOOK_SETTING)
        if row is not None and row.value.get("enabled"):
            sinks.append(
                WebhookSink(
                    row.value["url"],
                    self.q.box.decrypt(row.value["secret_enc"]),
                    allow_private=self.q.config.allow_private_webhooks,
                )
            )
        return sinks

    async def test_webhook(
        self,
        session: AsyncSession,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        row = await session.get(InstanceSetting, WEBHOOK_SETTING)
        if row is None:
            raise AuthError("not_available", status=404)
        sink = WebhookSink(
            row.value["url"],
            self.q.box.decrypt(row.value["secret_enc"]),
            allow_private=self.q.config.allow_private_webhooks,
        )
        try:
            await sink.send(
                [
                    {
                        "id": 0,
                        "event": "audit.test",
                        "occurred_at": self.q.clock().isoformat(),
                        "outcome": "success",
                    }
                ]
            )
        except Exception as exc:
            self.q.audit.write(
                session,
                Events.SINK_TESTED,
                outcome="failure",
                actor=actor,
                ctx=ctx,
                details={"sink": WEBHOOK_SINK},
            )
            await session.commit()
            raise AuthError("webhook_test_failed", status=502, reason=failure_text(exc)) from exc
        self.q.audit.write(
            session, Events.SINK_TESTED, actor=actor, ctx=ctx, details={"sink": WEBHOOK_SINK}
        )
        await session.commit()

    # ---- delivery ----

    async def deliver(
        self, session: AsyncSession, *, batch: int = 200, backfill: bool = True
    ) -> dict[str, DeliveryResult]:
        """One pass: send up to `batch` new events to every sink. A sink that fails keeps its
        place and is retried on the next pass. With `backfill=False` a new sink starts at the
        current end of the log instead of replaying history."""
        results: dict[str, DeliveryResult] = {}
        for sink in await self._configured(session):
            result = results.setdefault(sink.name, DeliveryResult())
            failures, retry_at = self._backoff.get(sink.name, (0, self.q.clock()))
            if failures >= 2 and self.q.clock() < retry_at:
                continue  # still backing off; the cursor stays where it is
            # SRV-102: a short lease (a row in the database, shared by every copy) instead of a row
            # lock held across the network send; the connection is free while the send runs
            lease = f"sink-lease:{sink.name}"
            if not await _LEASES.claim(session, lease, ttl=SINK_LEASE_SECONDS, now=self.q.clock()):
                await session.commit()
                continue  # another copy is delivering to this sink right now
            await session.commit()
            try:
                await self._deliver_one(session, sink, result, backfill, batch, failures)
            except BaseException:
                await session.rollback()  # so the lease below can still be given back
                raise
            finally:
                await _LEASES.release(session, lease)
                await session.commit()
        await self.retry_erasure_notices(session)
        return results

    async def _deliver_one(
        self,
        session: AsyncSession,
        sink: AuditSink,
        result: DeliveryResult,
        backfill: bool,
        batch: int,
        failures: int,
    ) -> None:
        state = (
            await session.execute(select(SinkState).where(SinkState.name == sink.name))
        ).scalar_one_or_none()
        if state is None:
            start = (
                0
                if backfill
                else (await session.execute(select(func.max(AuditLog.id)))).scalar() or 0
            )
            await insert_if_absent(
                session, SinkState, name=sink.name, last_id=start, updated_at=self.q.clock()
            )  # another copy may have made it first: either way the row is read next
            state = (
                await session.execute(select(SinkState).where(SinkState.name == sink.name))
            ).scalar_one()
        last_id = state.last_id
        settled = await self._settled(session)
        rows = (
            (
                await session.execute(
                    select(AuditLog)
                    .where(
                        AuditLog.id > last_id,
                        AuditLog.realm_id == INSTANCE_REALM_ID,  # an app's people stay out
                    )
                    .order_by(AuditLog.id)
                    .limit(batch)
                )
            )
            .scalars()
            .all()
        )
        # stop at the first row that is too new: nothing after it may be sent yet either
        for cut, row in enumerate(rows):
            if row.occurred_at > settled:
                rows = rows[:cut]
                break
        payload = [row_to_dict(r) for r in rows]
        newest = rows[-1].id if rows else last_id
        await session.commit()  # the connection goes back to the pool while the sink is called
        error = ""
        if rows:
            try:
                await sink.send(payload)
            except Exception as exc:  # noqa: BLE001  (any failure means "retry this batch later")
                error = failure_text(exc)
                result.error = error
                failures += 1
                wait = min(SINK_BACKOFF_MAX, SINK_BACKOFF_BASE * 2 ** max(0, failures - 2))
                self._backoff[sink.name] = (failures, self.q.clock() + timedelta(seconds=wait))
            else:
                self._backoff.pop(sink.name, None)
                result.delivered = len(rows)
        state = (
            await session.execute(
                select(SinkState)
                .where(SinkState.name == sink.name)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if state is None:  # the webhook was removed while it was sending
            return
        if rows and not error:
            state.last_id, state.last_error = max(state.last_id, newest), ""
        elif error:
            state.last_error = error
        state.updated_at = self.q.clock()
        await session.commit()

    async def _settled(self, session: AsyncSession) -> datetime:
        """Events with an `occurred_at` after this may not be committed yet and are not sent.
        Ids are handed out when a row is inserted but become visible when its transaction commits,
        so a later id can be seen first: read only rows old enough that every earlier writer has
        committed, or the cursor would step over a late one. SRV-025: with
        `sink_hold_for_open_transactions` (Postgres) the line is also held behind the start of
        the oldest other open transaction, so a transaction that runs longer than the lag cannot
        have its rows stepped over either."""
        cfg = self.q.config
        settled = self.q.clock() - timedelta(seconds=cfg.sink_commit_lag_seconds)
        if cfg.sink_hold_for_open_transactions and session.get_bind().dialect.name == "postgresql":
            oldest = (
                await session.execute(
                    text(
                        "SELECT min(xact_start) FROM pg_stat_activity "
                        "WHERE datname = current_database() AND pid <> pg_backend_pid() "
                        "AND xact_start IS NOT NULL AND backend_type = 'client backend'"
                    )
                )
            ).scalar()
            if oldest is not None:
                if oldest.tzinfo is None:
                    oldest = oldest.replace(tzinfo=settled.tzinfo)
                settled = min(settled, oldest)
        return settled

    async def announce_erasure(
        self, session: AsyncSession, user_id: uuid.UUID, pseudonym: str
    ) -> int:
        """PRIV-002: tell every sink that a person was erased, so a receiver that already holds
        their audit rows can remove or anonymise them. One event, `privacy.erasure`, with the raw
        id (`target_id`; the receiver's rows carry it as `actor_id` or `target_id`) and the
        `pseudonym` the log now uses. A sink that is down is retried (PRIV-303): the notice is kept
        in `qauth_sink_erasure_notices` and `retry_erasure_notices` resends it with a growing wait
        until the sink takes it or it is a week old; the row is deleted then, and the raw id with
        it. The erasure stands either way. Returns how many sinks took it at once."""
        now = self.q.clock()
        event = {
            "id": 0,
            "event": "privacy.erasure",
            "occurred_at": now.isoformat(),
            "outcome": "success",
            "target_type": "user",
            "target_id": str(user_id),
            "details": {"pseudonym": pseudonym, "action": "anonymise"},
        }
        taken = 0
        for sink in await self._configured(session):
            try:
                await sink.send([event])
                taken += 1
            except Exception as exc:  # noqa: BLE001  (an erasure must not fail on a sink)
                log.warning(
                    "erasure notice not delivered to %s (%s); will retry",
                    sink.name,
                    failure_text(exc),
                )
                session.add(
                    SinkErasureNotice(
                        sink_name=sink.name,
                        body=json.dumps(event),
                        attempts=1,
                        created_at=now,
                        next_attempt_at=now + timedelta(seconds=ERASURE_NOTICE_BACKOFF_BASE),
                    )
                )
        await session.commit()  # keeps the queued notices
        return taken

    async def retry_erasure_notices(self, session: AsyncSession, *, batch: int = 50) -> int:
        """PRIV-303: resend the notices that are due. Returns how many were delivered. A notice for
        a sink that no longer exists, or that is too old or has failed too often, is dropped with a
        log line (the sink name and age only)."""
        now = self.q.clock()
        lease = "sink-lease:erasure-notices"
        if not await _LEASES.claim(session, lease, ttl=SINK_LEASE_SECONDS, now=now):
            await session.commit()
            return 0
        await session.commit()
        delivered = 0
        try:
            due = (
                (
                    await session.execute(
                        select(SinkErasureNotice)
                        .where(SinkErasureNotice.next_attempt_at <= now)
                        .order_by(SinkErasureNotice.next_attempt_at)
                        .limit(batch)
                    )
                )
                .scalars()
                .all()
            )
            if not due:
                return 0
            sinks = {s.name: s for s in await self._configured(session)}
            await session.commit()  # the connection goes back to the pool while sinks are called
            for notice in due:
                nid, name, body = notice.id, notice.sink_name, json.loads(notice.body)
                attempts, created = notice.attempts, notice.created_at
                sink = sinks.get(name)
                if sink is None:
                    log.warning("erasure notice for removed sink %s dropped", name)
                    await session.execute(
                        delete(SinkErasureNotice).where(SinkErasureNotice.id == nid)
                    )
                    await session.commit()
                    continue
                try:
                    await sink.send([body])
                except Exception as exc:  # noqa: BLE001  (try again later, or give up when old)
                    attempts += 1
                    if (
                        attempts > ERASURE_NOTICE_MAX_ATTEMPTS
                        or now - created > ERASURE_NOTICE_MAX_AGE
                    ):
                        log.error(
                            "erasure notice for sink %s given up after %d attempts (%s)",
                            name,
                            attempts - 1,
                            failure_text(exc),
                        )
                        await session.execute(
                            delete(SinkErasureNotice).where(SinkErasureNotice.id == nid)
                        )
                    else:
                        wait = min(
                            ERASURE_NOTICE_BACKOFF_MAX,
                            ERASURE_NOTICE_BACKOFF_BASE * 2 ** (attempts - 1),
                        )
                        row = await session.get(SinkErasureNotice, nid)
                        if row is not None:
                            row.attempts = attempts
                            row.next_attempt_at = now + timedelta(seconds=wait)
                else:
                    delivered += 1
                    await session.execute(
                        delete(SinkErasureNotice).where(SinkErasureNotice.id == nid)
                    )
                await session.commit()
        finally:
            await _LEASES.release(session, lease)
            await session.commit()
        return delivered

    async def lag(self, session: AsyncSession) -> dict[str, int]:
        """How many events each sink still has to receive (for monitoring)."""
        newest = (
            await session.execute(
                select(func.max(AuditLog.id)).where(AuditLog.realm_id == INSTANCE_REALM_ID)
            )
        ).scalar() or 0  # sinks only see the instance pool's rows, so count only those
        rows = await session.execute(select(SinkState.name, SinkState.last_id))
        return {name: max(0, newest - last) for name, last in rows.all()}
