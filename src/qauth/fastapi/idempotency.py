# SPDX-License-Identifier: Apache-2.0
"""`Idempotency-Key` on the routes that create something (API-328).

A client that times out cannot tell whether its POST ran. Sent again with the same key, a creating
request runs once: the first answer is kept for 24 hours and a repeat gets it back with
`Idempotency-Replayed: true`. The key belongs to the caller (a hash of the credential), so one
person's keys never meet another's. Rules:

- the same key with a different method, path or body is `422 idempotency_key_reused`;
- the same key while the first request is still running is `409 idempotency_in_progress`;
- only a success (2xx) is kept; a refused request frees the key so the client can fix it and retry;
- routes whose answer shows a secret once (API tokens, SCIM tokens, app secrets, invitation links)
  are not listed here, so no secret is ever stored.

Pure ASGI middleware with its own short sessions, so it adds nothing to the route's transaction.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..models import IdempotencyKey

HEADER = "idempotency-key"
KEEP = timedelta(hours=24)
RUNNING = timedelta(minutes=2)  # a first request that died leaves its claim this long
MAX_KEY = 255
MAX_STORED = 256 * 1024

# the creating routes whose answer holds no secret
_PATHS = re.compile(
    r"/admin/(users|realms|roles|roles/assignments|sso-providers|projects/[^/]+/sso-providers)"
)


def covers(path: str) -> bool:
    """Whether a creating route (its path after the API prefix) takes the key."""
    return bool(_PATHS.fullmatch(path))


def _error(status: int, code: str) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
    body = json.dumps({"error": {"code": code}}).encode()
    return status, [(b"content-type", b"application/json")], body


async def _send(send: Send, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
    headers = [*headers, (b"content-length", str(len(body)).encode())]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class Idempotency:
    def __init__(
        self,
        app: ASGIApp,
        *,
        prefix: str,
        session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
        clock: Callable[[], datetime],
        authenticate: Callable[[str], Awaitable[bool]],
    ) -> None:
        self.app, self.prefix = app, prefix.rstrip("/")
        self.session_factory, self.clock = session_factory, clock
        self.authenticate = authenticate  # SEC-438: is this bearer a live session or API token

    def _applies(self, scope: Scope) -> bool:
        if scope["type"] != "http" or scope.get("method") != "POST":
            return False
        path = scope.get("path", "")
        return path.startswith(self.prefix + "/") and covers(path[len(self.prefix) :])

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        raw_key = headers.get(HEADER.encode())
        credential = headers.get(b"authorization")
        if raw_key is None or credential is None or not self._applies(scope):
            await self.app(scope, receive, send)
            return
        scheme, _, token = credential.decode("latin-1").partition(" ")
        # SEC-438: nothing is claimed, stored or replayed for a caller who is not signed in now;
        # the route itself answers 401 (a revoked token gets no old answer, a junk one no DB write)
        if scheme.lower() != "bearer" or not await self.authenticate(token.strip()):
            await self.app(scope, receive, send)
            return
        key = raw_key.decode("latin-1").strip()
        if not key or len(key) > MAX_KEY:
            await _send(send, *_error(422, "invalid_request"))
            return
        body = b""
        while True:  # the body is read here, then handed on again
            message = await receive()
            if message["type"] != "http.request":  # the client went away
                return
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        scope_id = hashlib.sha256(credential).hexdigest()
        fingerprint = hashlib.sha256(
            scope["method"].encode() + b"\0" + scope["path"].encode() + b"\0" + body
        ).hexdigest()
        now = self.clock()

        verdict = await self._claim(scope_id, key, fingerprint, now)
        if verdict is not None:
            status, out_headers, out_body = verdict
            await _send(send, status, out_headers, out_body)
            return

        replayed = False

        async def again() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        status = 500
        content_type = b""
        chunks: list[bytes] = []

        async def capture(message: Message) -> None:
            nonlocal status, content_type
            if message["type"] == "http.response.start":
                status = message["status"]
                content_type = dict(message.get("headers", [])).get(b"content-type", b"")
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
            await send(message)

        try:
            await self.app(scope, again, capture)
        except BaseException:
            await self._release(scope_id, key)
            raise
        data = b"".join(chunks)
        if 200 <= status < 300 and len(data) <= MAX_STORED:
            await self._store(scope_id, key, status, content_type.decode("latin-1"), data, now)
        else:
            await self._release(scope_id, key)

    async def _claim(
        self, scope_id: str, key: str, fingerprint: str, now: datetime
    ) -> tuple[int, list[tuple[bytes, bytes]], bytes] | None:
        """Take the key for this request (None), or say what to answer instead."""
        async with self.session_factory() as session:
            for _ in range(2):
                session.add(
                    IdempotencyKey(
                        scope=scope_id,
                        key=key,
                        fingerprint=fingerprint,
                        created_at=now,
                        expires_at=now + RUNNING,
                    )
                )
                try:
                    await session.commit()
                    return None
                except IntegrityError:
                    await session.rollback()
                row = (
                    await session.execute(
                        select(IdempotencyKey).where(
                            IdempotencyKey.scope == scope_id, IdempotencyKey.key == key
                        )
                    )
                ).scalar_one_or_none()
                if row is None:  # removed between the two statements: claim again
                    continue
                seen = (row.id, row.expires_at, row.fingerprint, row.status)
                kept = (row.content_type, row.body)
                await session.rollback()  # ends the read; `seen` and `kept` are plain values
                if seen[1] <= now:  # an old answer, or a first request that died
                    await self._drop(session, seen[0])
                    continue
                if seen[2] != fingerprint:
                    return _error(422, "idempotency_key_reused")
                if seen[3] is None:
                    return _error(409, "idempotency_in_progress")
                return (
                    seen[3],
                    [
                        (b"content-type", (kept[0] or "application/json").encode()),
                        (b"idempotency-replayed", b"true"),
                    ],
                    (kept[1] or "").encode(),
                )
        return _error(409, "idempotency_in_progress")

    @staticmethod
    async def _drop(session: AsyncSession, row_id: Any) -> None:
        await session.execute(delete(IdempotencyKey).where(IdempotencyKey.id == row_id))
        await session.commit()

    async def _store(
        self, scope_id: str, key: str, status: int, content_type: str, body: bytes, now: datetime
    ) -> None:
        async with self.session_factory() as session:
            await session.execute(
                update(IdempotencyKey)
                .where(IdempotencyKey.scope == scope_id, IdempotencyKey.key == key)
                .values(
                    status=status,
                    content_type=content_type,
                    body=body.decode("utf-8", "replace"),
                    expires_at=now + KEEP,
                )
            )
            await session.commit()

    async def _release(self, scope_id: str, key: str) -> None:
        async with self.session_factory() as session:
            await session.execute(
                delete(IdempotencyKey).where(
                    IdempotencyKey.scope == scope_id, IdempotencyKey.key == key
                )
            )
            await session.commit()
