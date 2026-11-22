# SPDX-License-Identifier: Apache-2.0
"""Opaque random tokens (refresh, invitation, API tokens). Only the hash is ever stored."""

from __future__ import annotations

import hashlib
import hmac
import secrets


def new_opaque_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """SHA-256 is enough because the token has 256 bits of entropy (no brute-force risk)."""
    return hashlib.sha256(token.encode()).hexdigest()


def tokens_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
