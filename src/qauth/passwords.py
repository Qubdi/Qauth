# SPDX-License-Identifier: Apache-2.0
"""Password hashing (argon2id) and password rules.

PLACEHOLDER: the rule IDs and the common-password list are qauth's own until they are checked
against QBase's `checkPassword`. The shape (a list of broken rule IDs) is final.
"""

from __future__ import annotations

import secrets
import unicodedata
from dataclasses import dataclass, field

from argon2 import PasswordHasher as _Argon2
from argon2.exceptions import InvalidHashError, VerificationError

from .errors import WeakPassword

MAX_PASSWORD_LENGTH = 1024  # longer inputs are refused before hashing, so they cannot cost CPU

RULE_MIN_LENGTH = "min_length"
RULE_TOO_LONG = "too_long"
RULE_CONTAINS_EMAIL = "contains_email_name"
RULE_TOO_COMMON = "too_common"
RULE_ALL_SAME = "all_same_char"

_COMMON = frozenset(
    [
        "password",
        "password1",
        "password12",
        "password123",
        "password1234",
        "passw0rd",
        "p@ssw0rd",
        "p@ssword",
        "1234567890",
        "12345678901",
        "123456789012",
        "0123456789",
        "1111111111",
        "0000000000",
        "1234512345",
        "qwertyuiop",
        "qwertyuiop1",
        "qwerty123456",
        "qwerty1234",
        "qazwsxedc",
        "asdfghjkl",
        "asdfghjkl1",
        "zxcvbnm123",
        "1q2w3e4r5t",
        "1q2w3e4r5t6y",
        "iloveyou123",
        "letmein123",
        "welcome123",
        "welcome1234",
        "admin12345",
        "administrator",
        "changeme123",
        "changeme1234",
        "abc1234567",
        "abcdefghij",
        "monkey1234",
        "dragon1234",
        "football123",
        "baseball123",
        "master1234",
        "sunshine123",
        "princess123",
        "trustno1234",
        "superman123",
        "starwars123",
        "whatever123",
        "passpass12",
        "qwertyui12",
        "11111111",
        "00000000",
    ]
)


def normalize_password(password: str) -> str:
    """NFKC, so the same password typed on another keyboard or device (composed or decomposed
    accents, full-width letters) is the same password."""
    return unicodedata.normalize("NFKC", password)


@dataclass(frozen=True)
class PasswordPolicy:
    min_length: int = 10
    max_length: int = MAX_PASSWORD_LENGTH
    extra_common: frozenset[str] = field(default_factory=frozenset)  # product-specific bans

    def check(self, password: str, email: str = "") -> list[str]:
        """Return the IDs of every rule the password breaks (empty list means acceptable)."""
        broken: list[str] = []
        if len(password) <= self.max_length * 4:  # normalising a huge input would be wasted work
            password = normalize_password(password)
        if len(password) < self.min_length:
            broken.append(RULE_MIN_LENGTH)
        if len(password) > self.max_length:
            broken.append(RULE_TOO_LONG)
        lowered = password.lower()
        local = email.split("@")[0].lower()
        if len(local) >= 4 and local in lowered:
            broken.append(RULE_CONTAINS_EMAIL)
        if lowered in _COMMON or lowered in {c.lower() for c in self.extra_common}:
            broken.append(RULE_TOO_COMMON)
        if len(password) > 1 and len(set(password)) == 1:
            broken.append(RULE_ALL_SAME)
        return broken

    def assert_ok(self, password: str, email: str = "") -> None:
        broken = self.check(password, email)
        if broken:
            raise WeakPassword(broken)


class PasswordHasher:
    """argon2id with the library's recommended parameters. Pass lower costs only in tests."""

    def __init__(
        self,
        *,
        time_cost: int | None = None,
        memory_cost: int | None = None,
        parallelism: int | None = None,
    ) -> None:
        params = {
            k: v
            for k, v in (
                ("time_cost", time_cost),
                ("memory_cost", memory_cost),
                ("parallelism", parallelism),
            )
            if v is not None
        }
        self._hasher = _Argon2(**params)
        self._dummy: str | None = None

    def hash(self, password: str) -> str:
        if len(password) > MAX_PASSWORD_LENGTH:
            raise WeakPassword([RULE_TOO_LONG])
        return self._hasher.hash(normalize_password(password))

    def verify(self, hashed: str, password: str) -> bool:
        if len(password) > MAX_PASSWORD_LENGTH:
            return False
        normalized = normalize_password(password)
        # hashes made before normalisation were over the raw text: still accept those
        for candidate in (normalized, password) if normalized != password else (password,):
            try:
                if self._hasher.verify(hashed, candidate):
                    return True
            except (VerificationError, InvalidHashError):
                continue
        return False

    def needs_rehash(self, hashed: str) -> bool:
        return self._hasher.check_needs_rehash(hashed)

    def verify_or_dummy(self, hashed: str | None, password: str) -> bool:
        """Always performs one hash verification, so an unknown account or an account without
        a password takes about as long as a wrong password."""
        if hashed is None:
            if self._dummy is None:
                self._dummy = self._hasher.hash(secrets.token_urlsafe(16))
            self.verify(self._dummy, password)
            return False
        return self.verify(hashed, password)
