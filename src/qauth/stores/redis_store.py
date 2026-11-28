# SPDX-License-Identifier: Apache-2.0
"""Optional Redis stores (the `redis` extra, included in the server image), used on top of Postgres.

Redis only holds short-lived state under the `qauth:` prefix. Failed-sign-in counters and lockouts live
only there while it is up, so a Redis restart clears them. The
rules are the same pure functions the Postgres stores use, applied under WATCH/MULTI so concurrent
requests cannot lose updates.

If Redis is unreachable, `Fallback*` wrappers move the same job to Postgres, and the revocation
cache stops answering (a miss means "ask the database"), so a revoked session is never allowed.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError, WatchError
from sqlalchemy.ext.asyncio import AsyncSession

from .base import (
    CachedSession,
    EphemeralStore,
    FailResult,
    ThrottleState,
    ThrottleStore,
    apply_fail,
    apply_hit,
    claim_until,
    locked_until,
)

log = logging.getLogger("qauth.redis")

_MARGIN = 60  # seconds a Redis key outlives the logical window, so cleanup never cuts a window


def _ts(dt: datetime | None) -> float | None:
    return None if dt is None else dt.timestamp()


def _dt(value: float | None) -> datetime | None:
    return None if value is None else datetime.fromtimestamp(value, UTC)


def _encode(state: ThrottleState) -> str:
    return json.dumps([state.count, _ts(state.window_start), _ts(state.locked_until)])


def _decode(raw: bytes | str | None) -> ThrottleState | None:
    if raw is None:
        return None
    count, start, locked = json.loads(raw)
    return ThrottleState(count, _dt(start), _dt(locked))  # type: ignore[arg-type]


async def _atomic(
    client: Redis, key: str, compute: Callable[[bytes | None], tuple[str, int, Any]]
) -> Any:
    """Read-modify-write one key under WATCH. `compute(raw)` returns (new value, ttl, result)."""
    async with client.pipeline(transaction=True) as pipe:
        for _ in range(20):
            try:
                await pipe.watch(key)
                raw = await pipe.get(key)
                value, ttl, result = compute(raw)
                pipe.multi()
                pipe.set(key, value, ex=ttl)
                await pipe.execute()
                return result
            except WatchError:
                continue
    raise RuntimeError("redis key kept changing; giving up")


class RedisThrottleStore:
    def __init__(self, client: Redis, prefix: str = "qauth:") -> None:
        self._r = client
        self._p = prefix + "thr:"

    async def check(self, session: AsyncSession, key: str, now: datetime) -> datetime | None:
        return locked_until(_decode(await self._r.get(self._p + key)), now)

    async def fail(
        self,
        session: AsyncSession,
        key: str,
        *,
        limit: int,
        window: int,
        lockout: int,
        now: datetime,
    ) -> FailResult:
        def compute(raw: bytes | None) -> tuple[str, int, FailResult]:
            new = apply_fail(_decode(raw), limit=limit, window=window, lockout=lockout, now=now)
            return _encode(new), window + lockout + _MARGIN, FailResult(new.count, new.locked_until)

        return await _atomic(self._r, self._p + key, compute)  # type: ignore[no-any-return]

    async def hit(self, session: AsyncSession, key: str, *, window: int, now: datetime) -> int:
        def compute(raw: bytes | None) -> tuple[str, int, int]:
            new = apply_hit(_decode(raw), window=window, now=now)
            return _encode(new), window + _MARGIN, new.count

        return await _atomic(self._r, self._p + key, compute)  # type: ignore[no-any-return]

    async def reset(self, session: AsyncSession, key: str) -> None:
        await self._r.delete(self._p + key)


class RedisEphemeralStore:
    def __init__(self, client: Redis, prefix: str = "qauth:") -> None:
        self._r = client
        self._p = prefix + "eph:"

    async def release(self, session: AsyncSession, key: str) -> None:
        await self._r.delete(self._p + key)

    async def claim(self, session: AsyncSession, key: str, *, ttl: int, now: datetime) -> bool:
        def compute(raw: bytes | None) -> tuple[str, int, bool]:
            existing = _dt(float(raw)) if raw is not None else None
            new = claim_until(existing, ttl=ttl, now=now)
            if new is None:
                return raw.decode() if raw else "0", ttl + _MARGIN, False  # unchanged
            return str(_ts(new)), ttl + _MARGIN, True

        return await _atomic(self._r, self._p + key, compute)  # type: ignore[no-any-return]


class RedisRevocationCache:
    """Per-session state with a short TTL. A revoke writes a tombstone first; if Redis cannot be
    written, the cache stops answering for `max_ttl` seconds, so no stale "active" entry (which
    would expire within that time anyway) can allow a revoked session."""

    def __init__(self, client: Redis, prefix: str = "qauth:", max_ttl: int = 60) -> None:
        self._r = client
        self._p = prefix + "sess:"
        self._max_ttl = max_ttl
        self._bypass_until = 0.0

    def _bypassed(self) -> bool:
        return time.monotonic() < self._bypass_until

    async def get(self, sid: uuid.UUID) -> CachedSession | None:
        if self._bypassed():
            return None
        try:
            raw = await self._r.get(self._p + sid.hex)
        except (RedisError, OSError):
            return None  # a miss: the caller asks the database
        if raw is None:
            return None
        user, sv, active = json.loads(raw)
        return CachedSession(uuid.UUID(user), sv, active)

    async def put(self, sid: uuid.UUID, value: CachedSession, ttl: int) -> None:
        if self._bypassed():
            return
        try:
            # NX: an entry (above all a revocation tombstone) is never overwritten by a stale put
            await self._r.set(
                self._p + sid.hex,
                json.dumps([str(value.user_id), value.sv, value.active]),
                ex=max(1, min(ttl, self._max_ttl)),
                nx=True,
            )
        except (RedisError, OSError):
            pass

    async def revoke(self, sids: list[uuid.UUID], ttl: int) -> None:
        if not sids:
            return
        tomb = json.dumps([str(uuid.UUID(int=0)), -1, False])
        try:
            async with self._r.pipeline(transaction=False) as pipe:
                for sid in sids:
                    pipe.set(self._p + sid.hex, tomb, ex=max(1, ttl))
                await pipe.execute()
        except (RedisError, OSError):
            log.warning("redis unreachable during revoke; cache bypassed for %ss", self._max_ttl)
            self._bypass_until = time.monotonic() + self._max_ttl


class _Breaker:
    """After a Redis failure, skip Redis for a few seconds instead of timing out on every call."""

    def __init__(self, cooldown: float) -> None:
        self._cooldown = cooldown
        self._open_until = 0.0

    @property
    def open(self) -> bool:
        return time.monotonic() < self._open_until

    def trip(self, what: str, exc: BaseException) -> None:
        log.warning("redis %s failed (%s); using Postgres for %ss", what, exc, self._cooldown)
        self._open_until = time.monotonic() + self._cooldown


class FallbackThrottleStore:
    """Redis first, Postgres when Redis fails. A lock may live in either store, so a check also
    looks at the other one: while the fallback is serving (and for `overlap` seconds after) the
    fallback is read next to Redis, and locks seen in Redis are remembered in this process so an
    outage does not lift them."""

    _MAX_REMEMBERED = 10_000

    def __init__(
        self,
        primary: ThrottleStore,
        fallback: ThrottleStore,
        cooldown: float = 5.0,
        overlap: float = 3600.0,
    ) -> None:
        self._primary, self._fallback = primary, fallback
        self._breaker = _Breaker(cooldown)
        self._overlap = overlap
        self._fallback_until = 0.0  # monotonic: the fallback holds state until about then
        self._pending_resets: set[str] = set()  # resets Redis missed; retried when it answers
        self._locks: dict[str, datetime] = {}  # locks Redis reported, kept through an outage

    def _remember(self, key: str, until: datetime | None) -> None:
        if until is None:
            return
        if len(self._locks) >= self._MAX_REMEMBERED:
            self._locks.pop(next(iter(self._locks)))
        self._locks[key] = until

    def _remembered(self, key: str, now: datetime) -> datetime | None:
        until = self._locks.get(key)
        if until is not None and until <= now:
            del self._locks[key]
            return None
        return until

    def _used_fallback(self) -> None:
        self._fallback_until = time.monotonic() + self._overlap

    async def _run(self, name: str, *args: Any, **kwargs: Any) -> Any:
        if not self._breaker.open:
            try:
                await self._flush_resets(args[0])
                return await getattr(self._primary, name)(*args, **kwargs)
            except (RedisError, OSError) as exc:
                self._breaker.trip(name, exc)
        self._used_fallback()
        return await getattr(self._fallback, name)(*args, **kwargs)

    async def _flush_resets(self, session: AsyncSession) -> None:
        while self._pending_resets:
            key = next(iter(self._pending_resets))
            await self._primary.reset(session, key)
            self._pending_resets.discard(key)

    async def check(self, session: AsyncSession, key: str, now: datetime) -> datetime | None:
        found: list[datetime] = []
        redis_down = self._breaker.open
        if not redis_down:
            try:
                await self._flush_resets(session)
                locked = await self._primary.check(session, key, now)
                if locked is not None:
                    self._remember(key, locked)
                    found.append(locked)
            except (RedisError, OSError) as exc:
                self._breaker.trip("check", exc)
                redis_down = True
        if redis_down:
            self._used_fallback()
            # SRV-342: what this process remembers only stands in for Redis while Redis is away;
            # when Redis answers, its answer wins, so a reset made by another copy takes effect here
            remembered = self._remembered(key, now)
            if remembered is not None:
                found.append(remembered)
        if (redis_down or time.monotonic() < self._fallback_until) and (
            self._primary is not self._fallback
        ):
            locked = await self._fallback.check(session, key, now)
            if locked is not None:
                found.append(locked)
        return max(found) if found else None

    async def fail(self, session: AsyncSession, key: str, **kw: Any) -> FailResult:
        result = await self._run("fail", session, key, **kw)
        if not self._breaker.open:
            self._remember(key, result.locked_until)
        return result  # type: ignore[no-any-return]

    async def hit(self, session: AsyncSession, key: str, **kw: Any) -> int:
        return await self._run("hit", session, key, **kw)  # type: ignore[no-any-return]

    async def reset(self, session: AsyncSession, key: str) -> None:
        self._locks.pop(key, None)
        if self._breaker.open:
            failed = True
        else:
            try:
                await self._primary.reset(session, key)
                failed = False
            except (RedisError, OSError) as exc:
                self._breaker.trip("reset", exc)
                failed = True
        if failed and len(self._pending_resets) < 10_000:
            self._pending_resets.add(key)  # else the key's own expiry clears it
        # a lock set while Redis was down lives in Postgres, so clear both
        if self._primary is not self._fallback:
            await self._fallback.reset(session, key)


class FallbackEphemeralStore:
    """One-time claims (codes, tickets, TOTP steps). A claim is also written to Postgres, so a
    Redis that was flushed or restarted cannot let a used code or ticket be claimed again; the
    claim succeeds only when both agree. Redis stays the fast first check."""

    def __init__(
        self, primary: EphemeralStore, fallback: EphemeralStore, cooldown: float = 5.0
    ) -> None:
        self._primary, self._fallback = primary, fallback
        self._breaker = _Breaker(cooldown)

    async def claim(self, session: AsyncSession, key: str, *, ttl: int, now: datetime) -> bool:
        if not self._breaker.open:
            try:
                if not await self._primary.claim(session, key, ttl=ttl, now=now):
                    return False
            except (RedisError, OSError) as exc:
                self._breaker.trip("claim", exc)
        # Redis said yes, or was down: Postgres has the last word (and keeps the mark)
        return await self._fallback.claim(session, key, ttl=ttl, now=now)

    async def release(self, session: AsyncSession, key: str) -> None:
        """Best effort: a claim that cannot be given back simply runs out (SRV-054)."""
        if not self._breaker.open:
            try:
                await self._primary.release(session, key)  # type: ignore[attr-defined]
            except (RedisError, OSError) as exc:
                self._breaker.trip("release", exc)
        release = getattr(self._fallback, "release", None)
        if release is not None:
            await release(session, key)


class RedisBus:
    """Pub/sub on one channel. Publishing uses the shared client (with its short timeouts); a
    subscriber opens a connection of its own with no read timeout, because waiting is its job."""

    def __init__(
        self, client: Redis, url: str, prefix: str = "qauth:", timeout: float = 2.0
    ) -> None:
        self._client, self._url, self._timeout = client, url, timeout
        self._channel = prefix + "invalidate"

    async def publish(self, message: str) -> None:
        await self._client.publish(self._channel, message)

    async def subscribe(self) -> AsyncIterator[str]:
        sub = Redis.from_url(
            self._url, socket_connect_timeout=self._timeout, health_check_interval=30
        )
        pubsub = sub.pubsub()
        try:
            await pubsub.subscribe(self._channel)
            yield ""  # SRV-107: "subscribed" marker (never a real message), see invalidation.listen
            async for item in pubsub.listen():
                if item.get("type") == "message":
                    data = item["data"]
                    yield data.decode() if isinstance(data, bytes) else str(data)
        finally:
            await pubsub.aclose()
            await sub.aclose()
