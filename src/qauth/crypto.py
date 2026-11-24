# SPDX-License-Identifier: Apache-2.0
"""Encryption at rest and keyed hashing, both derived from the single `secret_key`."""

from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import AuthError


def _derive(secret_key: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(
        secret_key.encode()
    )


def _fernet(secret_key: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(_derive(secret_key, b"qauth/secretbox")))


class SecretBox:
    """Authenticated encryption (Fernet) for MFA secrets, signing keys and similar values.

    With a `previous` key (while the secret key is being rotated) new values are written under
    `secret_key`, and values written under either key can still be read."""

    def __init__(self, secret_key: str, previous: str | None = None) -> None:
        self._current = _fernet(secret_key)
        keys = [self._current] + ([_fernet(previous)] if previous else [])
        self._fernet = MultiFernet(keys)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken as exc:
            raise AuthError("secret_unreadable", status=500) from exc

    def is_current(self, token: str) -> bool:
        """Written under the current key (nothing left to do for it when rotating)."""
        try:
            self._current.decrypt(token.encode())
        except InvalidToken:
            return False
        return True

    def rotate(self, token: str) -> str:
        """The same value, encrypted under the current key. `secret_unreadable` if neither the
        current nor the previous key opens it."""
        try:
            return self._fernet.rotate(token.encode()).decode()
        except InvalidToken as exc:
            raise AuthError("secret_unreadable", status=500) from exc


class KeyedHasher:
    """HMAC-SHA256 under a key derived from `secret_key`. Used for values that must be
    comparable but not readable, such as failed-login identifiers and IP addresses."""

    def __init__(self, secret_key: str, previous: str | None = None) -> None:
        self._key = _derive(secret_key, b"qauth/keyed-hash")
        self._old = _derive(previous, b"qauth/keyed-hash") if previous else None

    @staticmethod
    def _mac(key: bytes, value: str) -> str:
        return hmac.new(key, value.strip().lower().encode(), hashlib.sha256).hexdigest()

    def hash(self, value: str) -> str:
        return self._mac(self._key, value)

    def hashes(self, value: str) -> list[str]:
        """The hash under the current key, then under the previous one (while the secret key is
        being rotated). A hash cannot be re-keyed without the value, so a stored hash is looked up
        under both until it is replaced."""
        return [self._mac(self._key, value)] + ([self._mac(self._old, value)] if self._old else [])
