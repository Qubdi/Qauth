# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from dataclasses import dataclass

from .base import EphemeralStore, RevocationCache, ThrottleStore
from .db import DbEphemeralStore, DbThrottleStore, NullRevocationCache


@dataclass
class Stores:
    throttle: ThrottleStore
    ephemeral: EphemeralStore
    revocation: RevocationCache
    backend: str  # "postgres" | "redis"


def build_stores(
    redis_url: str | None = None,
    *,
    prefix: str = "qauth:",
    revocation_ttl: int = 60,
    cooldown: float = 5.0,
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
            RedisEphemeralStore,
            RedisRevocationCache,
            RedisThrottleStore,
        )
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "redis_url is set but the redis package is missing: pip install qauth[redis]"
        ) from exc

    client = Redis.from_url(redis_url)
    return Stores(
        FallbackThrottleStore(RedisThrottleStore(client, prefix), db_throttle, cooldown),
        FallbackEphemeralStore(RedisEphemeralStore(client, prefix), db_ephemeral, cooldown),
        RedisRevocationCache(client, prefix, revocation_ttl),
        "redis",
    )
