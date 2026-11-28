# SPDX-License-Identifier: Apache-2.0
"""In-process stores: for tests and single-process deployments. State is lost on restart and not
shared between workers, so production setups use the Postgres or Redis stores."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from .base import (
    CachedSession,
    FailResult,
    ThrottleState,
    apply_fail,
    apply_hit,
    claim_until,
    locked_until,
)

_SWEEP_EVERY = 1000  # writes between sweeps of keys nobody will read again
_STALE_AFTER = timedelta(days=1)  # longer than any window qauth counts in


class MemoryThrottleStore:
    def __init__(self) -> None:
        self._state: dict[str, ThrottleState] = {}
        self._writes = 0

    def _sweep(self, now: datetime) -> None:
        self._writes += 1
        if self._writes < _SWEEP_EVERY:
            return
        self._writes = 0
        for key, st in list(self._state.items()):
            ended = (
                st.locked_until if st.locked_until is not None else st.window_start + _STALE_AFTER
            )
            if ended <= now:
                del self._state[key]

    async def check(self, session: AsyncSession, key: str, now: datetime) -> datetime | None:
        return locked_until(self._state.get(key), now)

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
        new = apply_fail(self._state.get(key), limit=limit, window=window, lockout=lockout, now=now)
        self._state[key] = new
        self._sweep(now)
        return FailResult(new.count, new.locked_until)

    async def hit(self, session: AsyncSession, key: str, *, window: int, now: datetime) -> int:
        new = apply_hit(self._state.get(key), window=window, now=now)
        self._state[key] = new
        self._sweep(now)
        return new.count

    async def reset(self, session: AsyncSession, key: str) -> None:
        self._state.pop(key, None)


class MemoryEphemeralStore:
    def __init__(self) -> None:
        self._until: dict[str, datetime] = {}
        self._writes = 0

    async def release(self, session: AsyncSession, key: str) -> None:
        self._until.pop(key, None)

    async def claim(self, session: AsyncSession, key: str, *, ttl: int, now: datetime) -> bool:
        new = claim_until(self._until.get(key), ttl=ttl, now=now)
        if new is None:
            return False
        self._until[key] = new
        self._writes += 1
        if self._writes >= _SWEEP_EVERY:
            self._writes = 0
            self._until = {k: v for k, v in self._until.items() if v > now}
        return True


class LocalRevocationCache:
    """A tiny per-process cache. With `max_ttl` seconds it can delay noticing a revocation made
    by *another* process by at most that long; revocations made here apply at once. Keep it at 0
    (the default, no caching) for strict immediate revocation without Redis."""

    def __init__(self, max_ttl: int = 0) -> None:
        self._max_ttl = max_ttl
        self._items: dict[uuid.UUID, tuple[float, CachedSession]] = {}

    async def get(self, sid: uuid.UUID) -> CachedSession | None:
        item = self._items.get(sid)
        if item is None:
            return None
        if item[0] <= time.monotonic():
            del self._items[sid]
            return None
        return item[1]

    async def put(self, sid: uuid.UUID, value: CachedSession, ttl: int) -> None:
        ttl = min(ttl, self._max_ttl)
        if ttl > 0:
            if len(self._items) >= _SWEEP_EVERY:
                cutoff = time.monotonic()
                self._items = {k: v for k, v in self._items.items() if v[0] > cutoff}
            self._items[sid] = (time.monotonic() + ttl, value)

    async def revoke(self, sids: list[uuid.UUID], ttl: int) -> None:
        for sid in sids:
            self._items.pop(sid, None)
