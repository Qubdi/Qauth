# SPDX-License-Identifier: Apache-2.0
"""Time-ordered UUIDs (version 7)."""

from __future__ import annotations

import os
import time
import uuid


def new_id() -> uuid.UUID:
    """48-bit millisecond timestamp, then random bits (RFC 9562 UUIDv7)."""
    ms = time.time_ns() // 1_000_000
    rand = int.from_bytes(os.urandom(10), "big")
    value = (ms & 0xFFFFFFFFFFFF) << 80
    value |= 0x7 << 76  # version 7
    value |= ((rand >> 68) & 0xFFF) << 64  # rand_a (12 bits)
    value |= 0b10 << 62  # variant
    value |= rand & 0x3FFFFFFFFFFFFFFF  # rand_b (62 bits)
    return uuid.UUID(int=value)
