# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from .base import Bus, EphemeralStore, RevocationCache, ThrottleStore
from .db import DbEphemeralStore, DbThrottleStore, NullRevocationCache


@dataclass
class Stores:
    throttle: ThrottleStore
    ephemeral: EphemeralStore
    revocation: RevocationCache
    backend: str  # "postgres" | "redis"
    ping: Callable[[], Awaitable[bool]] | None = None  # Redis reachability (None without Redis)
    bus: Bus | None = None  # a channel between copies (Redis pub/sub); None: one copy only


def build_stores(
    redis_url: str | None = None,
    *,
    prefix: str = "qauth:",
    revocation_ttl: int = 60,
    cooldown: float = 5.0,
    timeout: float = 2.0,
) -> Stores:
    """Postgres stores by default. With `redis_url`, Redis takes over the fast jobs and falls back
    to Postgres if it is unreachable. Importing redis happens only here, so it stays optional."""
    db_throttle, db_ephemeral = DbThrottleStore(), DbEphemeralStore()
    if not redis_url:
        return Stores(db_throttle, db_ephemeral, NullRevocationCache(), "postgres")
    try:
        from redis.asyncio import Redis

        from .redis_store import (
            FallbackEphemeralStore,
            FallbackThrottleStore,
            RedisBus,
            RedisEphemeralStore,
            RedisRevocationCache,
            RedisThrottleStore,
        )
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "redis_url is set but the redis package is missing: install the `redis` extra"
        ) from exc

    # without timeouts a Redis that accepts connections but never answers would hang every
    # sign-in instead of failing over to Postgres
    client = Redis.from_url(redis_url, socket_timeout=timeout, socket_connect_timeout=timeout)

    async def ping() -> bool:
        try:
            return bool(await client.ping())
        except Exception:  # noqa: BLE001  (any failure means "not reachable")
            return False

    return Stores(
        FallbackThrottleStore(RedisThrottleStore(client, prefix), db_throttle, cooldown),
        FallbackEphemeralStore(RedisEphemeralStore(client, prefix), db_ephemeral, cooldown),
        RedisRevocationCache(client, prefix, revocation_ttl),
        "redis",
        ping,
        RedisBus(client, redis_url, prefix, timeout),
    )
