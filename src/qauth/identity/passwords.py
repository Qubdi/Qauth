# SPDX-License-Identifier: Apache-2.0
"""Password hashing (argon2id) and password rules.

The rules are QBase's `checkPassword` (length, a capital, a number, a symbol, not the email) plus
qauth's own extras (common-password list, one repeated character). The shape is a list of broken
rule IDs; `uppercase`, `number` and `symbol` use the same IDs as QBase. The common-password list is
`data/common_passwords.txt`.
"""

from __future__ import annotations

import secrets
import threading
import unicodedata
from dataclasses import dataclass, field, replace
from importlib import resources

from argon2 import PasswordHasher as _Argon2
from argon2.exceptions import InvalidHashError, VerificationError

from ..errors import AuthError, WeakPassword

MAX_PASSWORD_LENGTH = 1024  # longer inputs are refused before hashing, so they cannot cost CPU

RULE_MIN_LENGTH = "min_length"
RULE_TOO_LONG = "too_long"
RULE_CONTAINS_EMAIL = "contains_email_name"
RULE_TOO_COMMON = "too_common"
RULE_ALL_SAME = "all_same_char"
RULE_UPPERCASE = "uppercase"
RULE_NUMBER = "number"
RULE_SYMBOL = "symbol"

MIN_LOCAL_PART = 3  # a shorter part before the @ would match almost any password


def _has_capital(text: str) -> bool:
    return any(unicodedata.category(c) == "Lu" for c in text)


def _has_number(text: str) -> bool:
    return any(unicodedata.category(c) == "Nd" for c in text)


def _has_symbol(text: str) -> bool:
    """Anything that is not a letter, a number or whitespace (a space is allowed in a password
    but does not count as a symbol)."""
    return any(unicodedata.category(c)[0] not in "LN" and not c.isspace() for c in text)


def generate_password(length: int = 16) -> str:
    """A random password that meets every rule (a capital, a number and a symbol included), for the
    temporary passwords an admin hands over."""
    upper, lower = "ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz"
    digits, symbols = "23456789", "!#$%&*+-=?@^_"
    pool = upper + lower + digits + symbols
    chars = [secrets.choice(c) for c in (upper, lower, digits, symbols)]
    chars += [secrets.choice(pool) for _ in range(max(length, 12) - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _load_common() -> frozenset[str]:
    """The common-password list shipped with the package (lower-case, one per line), read once."""
    text = resources.files("qauth").joinpath("data/common_passwords.txt").read_text("utf-8")
    return frozenset(line.strip() for line in text.splitlines() if line.strip())


_COMMON = _load_common()


def normalize_password(password: str) -> str:
    """NFKC, so the same password typed on another keyboard or device (composed or decomposed
    accents, full-width letters) is the same password."""
    return unicodedata.normalize("NFKC", password)


@dataclass(frozen=True)
class PasswordPolicy:
    min_length: int = 12
    max_length: int = MAX_PASSWORD_LENGTH
    require_capital: bool = True
    require_number: bool = True
    require_symbol: bool = True
    block_common: bool = True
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
        address = email.strip().lower()
        local = address.split("@")[0]
        if address and (address in lowered or (len(local) >= MIN_LOCAL_PART and local in lowered)):
            broken.append(RULE_CONTAINS_EMAIL)
        if self.require_capital and not _has_capital(password):
            broken.append(RULE_UPPERCASE)
        if self.require_number and not _has_number(password):
            broken.append(RULE_NUMBER)
        if self.require_symbol and not _has_symbol(password):
            broken.append(RULE_SYMBOL)
        if (self.block_common and lowered in _COMMON) or lowered in {
            c.lower() for c in self.extra_common
        }:
            broken.append(RULE_TOO_COMMON)
        if len(password) > 1 and len(set(password)) == 1:
            broken.append(RULE_ALL_SAME)
        return broken

    def tightened(
        self,
        *,
        min_length: int | None = None,
        capital: bool = False,
        number: bool = False,
        symbol: bool = False,
        common: bool = False,
    ) -> PasswordPolicy:
        """This policy with a project's extra demands added. It can only get stricter: a longer
        minimum, a switch turned on, never a rule dropped."""
        return replace(
            self,
            min_length=max(self.min_length, min_length or 0),
            require_capital=self.require_capital or capital,
            require_number=self.require_number or number,
            require_symbol=self.require_symbol or symbol,
            block_common=self.block_common or common,
        )

    def assert_ok(self, password: str, email: str = "") -> None:
        broken = self.check(password, email)
        if broken:
            raise WeakPassword(broken)


class _Slot:
    """Releases the hasher's slot when the `with` block ends."""

    def __init__(self, gate: threading.BoundedSemaphore) -> None:
        self._gate = gate

    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc: object) -> None:
        self._gate.release()


class PasswordHasher:
    """argon2id with the library's recommended parameters. Pass lower costs only in tests."""

    def __init__(
        self,
        *,
        time_cost: int | None = None,
        memory_cost: int | None = None,
        parallelism: int | None = None,
        max_concurrency: int = 4,
        wait_seconds: float = 5.0,
    ) -> None:
        # SRV-076: each argon2 run holds tens of MiB and a core; more than `max_concurrency` at once
        # only queues. A run that cannot start within `wait_seconds` is refused with a 503 instead of
        # piling up threads and memory under a burst of sign-in attempts.
        self._gate = threading.BoundedSemaphore(max(1, max_concurrency))
        self._wait = wait_seconds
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

    def _slot(self) -> _Slot:
        if not self._gate.acquire(timeout=self._wait):
            raise AuthError("server_busy", status=503, retry_after=2)
        return _Slot(self._gate)

    def hash(self, password: str) -> str:
        if len(password) > MAX_PASSWORD_LENGTH:
            raise WeakPassword([RULE_TOO_LONG])
        with self._slot():
            return self._hasher.hash(normalize_password(password))

    def verify(self, hashed: str, password: str) -> bool:
        if len(password) > MAX_PASSWORD_LENGTH:
            return False
        normalized = normalize_password(password)
        # hashes made before normalisation were over the raw text: still accept those
        with self._slot():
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
