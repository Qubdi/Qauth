# SPDX-License-Identifier: Apache-2.0
"""Encryption at rest and keyed hashing, both derived from the single `secret_key`."""

from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import AuthError


def _derive(secret_key: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(
        secret_key.encode()
    )


class SecretBox:
    """Authenticated encryption (Fernet) for MFA secrets, signing keys and similar values."""

    def __init__(self, secret_key: str) -> None:
        self._fernet = Fernet(base64.urlsafe_b64encode(_derive(secret_key, b"qauth/secretbox")))

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken as exc:
            raise AuthError("secret_unreadable", status=500) from exc


class KeyedHasher:
    """HMAC-SHA256 under a key derived from `secret_key`. Used for values that must be
    comparable but not readable, such as failed-login identifiers and IP addresses."""

    def __init__(self, secret_key: str) -> None:
        self._key = _derive(secret_key, b"qauth/keyed-hash")

    def hash(self, value: str) -> str:
        return hmac.new(self._key, value.strip().lower().encode(), hashlib.sha256).hexdigest()
