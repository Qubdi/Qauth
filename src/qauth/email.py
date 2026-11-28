# SPDX-License-Identifier: Apache-2.0
"""Email: mailers, SMTP settings stored in the database, and the outbox.

Mail is never sent inside a request. An action writes a row to the outbox in its own transaction,
and `process()` (a cron job, `qauth send-outbox`, or a loop) sends it with retries, so a mail outage
never blocks or fails a request.
"""

from __future__ import annotations

import asyncio
import ipaddress
import smtplib
import socket
import ssl
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from email.message import EmailMessage
from typing import TYPE_CHECKING, Any, Protocol

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from .batching import delete_batched
from .config import RequestContext
from .errors import AuthError, Conflict
from .models import INSTANCE_REALM_ID, InstanceSetting, OutboxMessage

if TYPE_CHECKING:
    from .app import Qauth

SETTING = "smtp"
SECURITY_MODES = ("starttls", "ssl", "none")
# A project's own SMTP server may only be on a mail port: the settings are written by project
# admins, and any port would turn "send a test mail" into a way to probe the network.
PROJECT_SMTP_PORTS = frozenset({25, 465, 587, 2525})
NO_MAILER_RETRY = timedelta(minutes=5)  # how soon a message with no mailer is looked at again
PENDING_TTL = timedelta(days=2)  # an unsent message (a reset link, say) is dropped after this


@dataclass(frozen=True)
class Mail:
    to: str
    subject: str
    body: str


class Mailer(Protocol):
    async def send(self, mail: Mail) -> None:
        """Deliver one message or raise."""


_SMTP_POOL: ThreadPoolExecutor | None = None


def _smtp_pool() -> ThreadPoolExecutor:
    global _SMTP_POOL
    if _SMTP_POOL is None:
        _SMTP_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="qauth-smtp")
    return _SMTP_POOL


class SmtpMailer:
    def __init__(
        self,
        host: str,
        port: int,
        sender: str,
        *,
        username: str = "",
        password: str = "",
        security: str = "starttls",
        timeout: float = 10.0,
        require_public: bool = False,
    ) -> None:
        self.host, self.port, self.sender = host, port, sender
        self.require_public = require_public
        self.username, self.password = username, password
        self.security, self.timeout = security, timeout

    def _addresses(self) -> list[str]:
        """Resolve the server name once; the connection then goes to these addresses, so a
        second DNS answer cannot redirect it (the name is kept for the TLS check)."""
        try:
            ipaddress.ip_address(self.host)
            found = [self.host]
        except ValueError:
            if self.host.lower() in {"localhost", "localhost.localdomain"} and self.require_public:
                raise OSError("the SMTP host is not a public address") from None
            infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
            found = list(dict.fromkeys(str(info[4][0]) for info in infos))
        if self.require_public and not all(ipaddress.ip_address(a).is_global for a in found):
            raise OSError("the SMTP host is not a public address")
        return found

    def _connect(self, context: ssl.SSLContext) -> smtplib.SMTP:
        last: OSError = OSError("no address for the SMTP host")
        for address in self._addresses():
            client: smtplib.SMTP = (
                smtplib.SMTP_SSL(timeout=self.timeout, context=context)
                if self.security == "ssl"
                else smtplib.SMTP(timeout=self.timeout)
            )
            client._host = self.host  # server name for the TLS check, whatever address we dial
            try:
                client.connect(address, self.port)
            except OSError as exc:
                last = exc
                client.close()
                continue
            return client
        raise last

    def _send_blocking(self, mail: Mail) -> None:
        message = EmailMessage()  # the stdlib class rejects header injection (newlines)
        message["From"], message["To"], message["Subject"] = self.sender, mail.to, mail.subject
        message.set_content(mail.body)
        if self.username and self.security == "none":
            raise ValueError("refusing to send an SMTP password without encryption")
        context = ssl.create_default_context()
        client = self._connect(context)
        with client:
            if self.security == "starttls":
                client.starttls(context=context)
            if self.username:
                client.login(self.username, self.password)
            client.send_message(message)

    def _deadline(self) -> float:
        return self.timeout * 3 + 5  # connect, TLS and login/send each have `timeout` of their own

    async def send(self, mail: Mail) -> None:
        # SRV-367: its own small pool (argon2 and other to_thread work cannot be starved by slow
        # SMTP servers) and an overall deadline for connect + TLS + login + send. A send that
        # times out is abandoned (its thread ends on the socket timeout) and counts as a failure.
        loop = asyncio.get_running_loop()
        await asyncio.wait_for(
            loop.run_in_executor(_smtp_pool(), self._send_blocking, mail),
            timeout=self._deadline(),
        )


class MemoryMailer:
    """For tests and local development: keeps messages instead of sending them."""

    def __init__(self) -> None:
        self.sent: list[Mail] = []
        self.fail = False

    async def send(self, mail: Mail) -> None:
        if self.fail:
            raise RuntimeError("simulated mail outage")
        self.sent.append(mail)


def project_key(client_id: str) -> str:
    """Where a project's own SMTP settings live (an InstanceSetting key)."""
    return f"email:{client_id}"


class EmailService:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    # ---- settings ----

    async def settings(self, session: AsyncSession, key: str = SETTING) -> dict[str, Any] | None:
        row = await session.get(InstanceSetting, key)
        return None if row is None else dict(row.value)

    async def public_settings(self, session: AsyncSession, key: str = SETTING) -> dict[str, Any]:
        """The settings without the password, for the admin screen."""
        data = await self.settings(session, key) or {}
        data.pop("password_enc", None)
        data["password_set"] = bool((await self.settings(session, key) or {}).get("password_enc"))
        return data

    async def enabled(self, session: AsyncSession, *, project: str | None = None) -> bool:
        """Email works when a mailer was injected, or SMTP was configured and its test succeeded.
        For a project: its own choice (inherit the instance mailer, its own SMTP, or off)."""
        if project is not None:
            mode = await self.q.projects.email_mode(session, project)
            if mode == "off":
                return False
            if mode == "own":
                data = await self.settings(
                    session, await self.q.projects.email_key(session, project)
                )
                return bool(data and data.get("enabled"))
        if self.q.mailer is not None:
            return True
        data = await self.settings(session)
        return bool(data and data.get("enabled"))

    async def enabled_own(self, session: AsyncSession, client_id: str) -> bool:
        data = await self.settings(session, await self.q.projects.email_key(session, client_id))
        return bool(data and data.get("enabled"))

    async def _settings_realm(self, session: AsyncSession, key: str) -> uuid.UUID | None:
        """The pool a settings key belongs to (SEC-331), so the audit row lands in that pool's log:
        a group's key names it, an app's own key names the app. None for the instance's own."""
        if key == SETTING:
            return None
        prefix = "email:pool:"
        if key.startswith(prefix):
            try:
                return uuid.UUID(key[len(prefix) :])
            except ValueError:
                return None
        client = await self.q.oidc._client(session, key.removeprefix("email:"))
        return client.realm_id if client is not None else None

    async def configure(
        self,
        session: AsyncSession,
        *,
        host: str,
        port: int,
        sender: str,
        username: str = "",
        password: str | None = None,
        security: str = "starttls",
        key: str = SETTING,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Save SMTP settings. Email stays OFF until `send_test` succeeds with them."""
        if security not in SECURITY_MODES or not host.strip() or not 0 < port < 65536:
            raise AuthError("invalid_smtp_settings", status=422)
        if "@" not in sender or "\n" in sender or "\r" in sender:
            raise AuthError("invalid_smtp_settings", status=422)
        if security == "none" and username:  # the login would cross the network in clear text
            raise AuthError("invalid_smtp_settings", status=422)
        if key != SETTING and not self.q.config.allow_private_smtp:
            # a project's own server: mail ports only, and not a name or address on our network
            # (names are resolved again, and the address checked, whenever a connection is made)
            name = host.strip().strip("[]").lower()
            try:
                private = not ipaddress.ip_address(name).is_global
            except ValueError:
                private = name in {"localhost", "localhost.localdomain"}
            if port not in PROJECT_SMTP_PORTS or private:
                raise AuthError("invalid_smtp_settings", status=422)
        previous = await self.settings(session, key) or {}
        moved = (previous.get("host"), previous.get("port"), previous.get("username")) != (
            host.strip(),
            port,
            username,
        )
        # a stored password is never carried to another server or login: it must be typed again
        password_enc = (
            self.q.box.encrypt(password)
            if password is not None
            else ("" if moved else previous.get("password_enc", ""))
        )
        value = {
            "host": host.strip(),
            "port": port,
            "sender": sender.strip(),
            "username": username,
            "password_enc": password_enc,
            "security": security,
            "enabled": False,
            "tested_at": None,
        }
        row = await session.get(InstanceSetting, key)
        if row is None:
            session.add(InstanceSetting(key=key, value=value))
        else:
            row.value = value
        self.q.audit.write(
            session,
            Events.EMAIL_SETTINGS,
            actor=actor,
            ctx=ctx,
            details={"host": host, "port": port, "security": security, "enabled": False},
            realm_id=await self._settings_realm(session, key),
        )
        await session.commit()

    async def disable(
        self,
        session: AsyncSession,
        *,
        key: str = SETTING,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        if key == SETTING and (
            self.q.config.require_verified_email
            or (await self.q.signup.settings(session))["require_verified"]
        ):
            # turning email off would leave people who have not verified unable to ever do so
            raise Conflict("verified_email_required")
        row = await session.get(InstanceSetting, key)
        if row is not None and row.value.get("enabled"):
            row.value = {**row.value, "enabled": False}
            self.q.audit.write(
                session,
                Events.EMAIL_SETTINGS,
                actor=actor,
                ctx=ctx,
                details={"enabled": False},
                realm_id=await self._settings_realm(session, key),
            )
        await session.commit()

    def _mailer(self, data: dict[str, Any] | None, *, own: bool = False) -> Mailer:
        if self.q.mailer is not None and not own:
            return self.q.mailer
        if not data:
            raise AuthError("not_available", status=404)
        password = self.q.box.decrypt(data["password_enc"]) if data.get("password_enc") else ""
        return SmtpMailer(
            data["host"],
            data["port"],
            data["sender"],
            username=data.get("username", ""),
            password=password,
            security=data.get("security", "starttls"),
            require_public=own and not self.q.config.allow_private_smtp,
        )

    async def send_test(
        self,
        session: AsyncSession,
        to: str,
        *,
        key: str = SETTING,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Send a real message with the saved settings. Only a success turns email on."""
        from .identity.accounts import normalize_email

        if not self.q.config.public_url:
            # SRV-050: with no public_url every link in a mail is relative and opens nothing
            raise AuthError("public_url_required", status=409)
        to = normalize_email(to)
        data = await self.settings(session, key)
        mailer = self._mailer(data, own=key != SETTING)
        try:
            await mailer.send(Mail(to, "qauth test message", "Email delivery is working."))
        except Exception as exc:
            # a project's writers must not read what the server said (or which addresses were
            # refused): that would show them what is reachable from here
            reason = str(exc)[:200] if key == SETTING else type(exc).__name__
            raise AuthError("smtp_test_failed", status=502, reason=reason) from exc
        row = await session.get(InstanceSetting, key)
        if row is not None:
            row.value = {**row.value, "enabled": True, "tested_at": self.q.clock().isoformat()}
        self.q.audit.write(
            session,
            Events.EMAIL_SETTINGS,
            actor=actor,
            ctx=ctx,
            details={"enabled": True},
            realm_id=await self._settings_realm(session, key),
        )
        await session.commit()

    # ---- outbox ----

    def queue(
        self,
        session: AsyncSession,
        to: str,
        subject: str,
        body: str,
        *,
        project: str | None = None,
        realm_id: uuid.UUID | None = None,
        priority: int = 0,
    ) -> None:
        """Add a message to the outbox in the caller's transaction (no commit, no sending).
        `project` (a client_id) makes it follow that project's email choice when it is sent.
        `realm_id` is the pool of the person it is for (erasing someone removes only their pool's
        mail to that address)."""
        now = self.q.clock()
        session.add(
            OutboxMessage(
                to_address=to,
                subject=subject[:300],
                body=body[:20000],
                project=project,
                realm_id=realm_id,
                priority=priority,
                next_attempt_at=now,
                created_at=now,
            )
        )

    async def process(self, session: AsyncSession, limit: int = 100) -> tuple[int, int]:
        """Send due messages. Returns (sent, failed this pass). Failures back off and retry.

        Each message is claimed (marked "sending") and committed before the mailer is called, so
        no row lock is held while a slow SMTP server answers, and a crash can leave at most the
        one message in flight (it is queued again after `outbox_send_timeout`)."""
        cfg = self.q.config
        now = self.q.clock()
        await session.execute(
            update(OutboxMessage)
            .where(OutboxMessage.status == "sending", OutboxMessage.next_attempt_at <= now)
            .values(status="pending")
        )
        await session.commit()
        sent = failed = 0
        mailers: dict[str | None, Mailer | None] = {}

        async def mailer_for(project: str | None) -> Mailer | None:
            """None means "not configured yet": the message stays queued."""
            if project not in mailers:
                try:
                    mode = (
                        await self.q.projects.email_mode(session, project) if project else "inherit"
                    )
                    if mode == "own":
                        data = await self.settings(
                            session, await self.q.projects.email_key(session, project or "")
                        )
                    else:
                        data = await self.settings(session)
                    # disabled or untested settings must not send queued mail
                    if (self.q.mailer is None or mode == "own") and not (
                        data and data.get("enabled")
                    ):
                        raise AuthError("not_available", status=404)
                    mailers[project] = self._mailer(data, own=mode == "own")
                except AuthError:
                    mailers[project] = None
            return mailers[project]

        for _ in range(limit):
            now = self.q.clock()
            row = (
                await session.execute(
                    select(OutboxMessage)
                    .where(OutboxMessage.status == "pending", OutboxMessage.next_attempt_at <= now)
                    .order_by(
                        OutboxMessage.priority.desc(),
                        OutboxMessage.next_attempt_at,
                        OutboxMessage.created_at,
                    )
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
            ).scalar_one_or_none()
            if row is None:
                break
            # SRV-041: mail with no app named (reset, alerts) for a person of an app's or group's pool
            # follows that pool's email choice, not the instance mailer
            project = row.project
            if project is None and row.realm_id is not None and row.realm_id != INSTANCE_REALM_ID:
                project = await self.q.realms.any_client(session, row.realm_id)
            if project and await self.q.projects.email_mode(session, project) == "off":
                row.status, row.last_error = "failed", "email is off for this project"
                row.body = ""
                failed += 1
                await session.commit()
                continue
            mailer = await mailer_for(project)
            if mailer is None:
                # nothing can send it yet: look again later, so it does not sit at the head of
                # the queue and starve the messages behind it
                row.next_attempt_at = now + NO_MAILER_RETRY
                await session.commit()
                continue
            mail = Mail(row.to_address, row.subject, row.body)
            row_id = row.id
            row.status = "sending"
            row.next_attempt_at = now + timedelta(seconds=cfg.outbox_send_timeout)
            await session.commit()  # release the row lock before the network call
            error: Exception | None = None
            try:
                await mailer.send(mail)
            except Exception as exc:  # noqa: BLE001  (any mailer failure means "retry later")
                error = exc
            row = await session.get(OutboxMessage, row_id, populate_existing=True)
            if row is None:  # erased while it was being sent
                continue
            if error is None:
                row.status, row.sent_at = "sent", self.q.clock()
                row.body = ""  # the message may hold a reset link: keep it only until it is sent
                sent += 1
            else:
                row.attempts += 1
                row.last_error = str(error)[:500]
                failed += 1
                if row.attempts >= cfg.outbox_max_attempts:
                    row.status, row.body = "failed", ""
                else:
                    row.status = "pending"
                    wait = min(60 * 2**row.attempts, 3600)
                    row.next_attempt_at = self.q.clock() + timedelta(seconds=wait)
            await session.commit()
        return sent, failed

    async def purge(self, session: AsyncSession, keep_days: int = 30) -> int:
        now = self.q.clock()
        # a message that could not be sent for days is dropped, so its links do not linger
        await session.execute(
            update(OutboxMessage)
            .where(
                OutboxMessage.status == "pending",
                OutboxMessage.created_at < now - PENDING_TTL,
            )
            .values(status="failed", body="", last_error="expired before it could be sent")
        )
        cutoff = now - timedelta(days=keep_days)
        await session.commit()
        return await delete_batched(
            session,
            OutboxMessage,
            OutboxMessage.id,
            OutboxMessage.status.in_(("sent", "failed")),
            OutboxMessage.created_at < cutoff,
        )

    async def stats(self, session: AsyncSession) -> dict[str, int]:
        from sqlalchemy import func

        rows = await session.execute(
            select(OutboxMessage.status, func.count()).group_by(OutboxMessage.status)
        )
        return {status: count for status, count in rows.all()}
