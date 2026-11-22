# SPDX-License-Identifier: Apache-2.0
"""Pluggable stores for short-lived state. Postgres is the default and the source of truth;
Redis (`qauth.stores.redis`) is an optional accelerator with the same behavior."""

from .base import (
    CachedSession,
    EphemeralStore,
    FailResult,
    RevocationCache,
    ThrottleState,
    ThrottleStore,
    apply_fail,
    apply_hit,
    claim_until,
)
from .db import DbEphemeralStore, DbThrottleStore, NullRevocationCache
from .memory import LocalRevocationCache, MemoryEphemeralStore, MemoryThrottleStore

__all__ = [
    "CachedSession",
    "DbEphemeralStore",
    "DbThrottleStore",
    "EphemeralStore",
    "FailResult",
    "LocalRevocationCache",
    "MemoryEphemeralStore",
    "MemoryThrottleStore",
    "NullRevocationCache",
    "RevocationCache",
    "ThrottleState",
    "ThrottleStore",
    "apply_fail",
    "apply_hit",
    "claim_until",
]
