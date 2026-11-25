# SPDX-License-Identifier: Apache-2.0
"""Store interfaces and the pure rules every implementation shares.

The rules (`apply_fail`, `apply_hit`, `claim_until`) are plain functions of the stored state and
an explicit `now`, so the Postgres, memory and Redis stores behave identically and tests can use
a fake clock. `session` is the caller's database session; stores that do not use the database
(memory, Redis) ignore it.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from sqlalchemy.ext.asyncio import AsyncSession

# ---- throttle rules ----


@dataclass(frozen=True)
class ThrottleState:
    count: int
    window_start: datetime
    locked_until: datetime | None = None


@dataclass(frozen=True)
class FailResult:
    count: int
    locked_until: datetime | None


def apply_fail(
    state: ThrottleState | None, *, limit: int, window: int, lockout: int, now: datetime
) -> ThrottleState:
    """Record one failure. A fixed window counts failures. Reaching `limit` locks the key for
    `lockout` seconds. When a lock or a window ends, counting starts again from zero."""
    if state is not None:
        if state.locked_until is not None and state.locked_until <= now:
            state = None  # the lock ended
        elif state.locked_until is None and now - state.window_start >= timedelta(seconds=window):
            state = None  # the window ended
    if state is None:
        state = ThrottleState(0, now, None)
    count = state.count + 1
    locked = state.locked_until
    if locked is None and count >= limit:
        locked = now + timedelta(seconds=lockout)
    return ThrottleState(count, state.window_start, locked)


def apply_hit(state: ThrottleState | None, *, window: int, now: datetime) -> ThrottleState:
    """Count one event in a fixed window (plain rate limiting, no lock)."""
    if state is None or now - state.window_start >= timedelta(seconds=window):
        return ThrottleState(1, now, None)
    return ThrottleState(state.count + 1, state.window_start, None)


def locked_until(state: ThrottleState | None, now: datetime) -> datetime | None:
    if state is not None and state.locked_until is not None and state.locked_until > now:
        return state.locked_until
    return None


def claim_until(existing: datetime | None, *, ttl: int, now: datetime) -> datetime | None:
    """New expiry if `now` may claim the key, or None if someone holds an unexpired claim."""
    if existing is not None and existing > now:
        return None
    return now + timedelta(seconds=ttl)


# ---- interfaces ----


class ThrottleStore(Protocol):
    async def check(self, session: AsyncSession, key: str, now: datetime) -> datetime | None:
        """When the key is locked, the time the lock ends; otherwise None."""

    async def fail(
        self,
        session: AsyncSession,
        key: str,
        *,
        limit: int,
        window: int,
        lockout: int,
        now: datetime,
    ) -> FailResult: ...

    async def hit(self, session: AsyncSession, key: str, *, window: int, now: datetime) -> int:
        """Count an event in a fixed window and return the count so far."""

    async def reset(self, session: AsyncSession, key: str) -> None: ...


class EphemeralStore(Protocol):
    async def claim(self, session: AsyncSession, key: str, *, ttl: int, now: datetime) -> bool:
        """True the first time a key is claimed within its `ttl`, False while the claim is held.
        Used for one-time marks (MFA ticket, TOTP step) and for throttling housekeeping writes."""


class Bus(Protocol):
    """A broadcast channel between the copies of one instance, for "something changed, forget what
    you remember". Messages are best effort: a copy that misses one falls back to its caches'
    expiry times, so nothing depends on delivery."""

    async def publish(self, message: str) -> None: ...

    def subscribe(self) -> AsyncIterator[str]:
        """Messages published after the call, from every copy (this one included), until closed."""


@dataclass(frozen=True)
class CachedSession:
    user_id: uuid.UUID
    sv: int
    active: bool


class RevocationCache(Protocol):
    """An optional shortcut in front of the session table. A miss (None) always means "ask the
    database". A revoke is written before the call returns, so a cache never allows a session the
    database has revoked."""

    async def get(self, sid: uuid.UUID) -> CachedSession | None: ...

    async def put(self, sid: uuid.UUID, value: CachedSession, ttl: int) -> None: ...

    async def revoke(self, sids: list[uuid.UUID], ttl: int) -> None: ...
