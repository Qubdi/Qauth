# SPDX-License-Identifier: Apache-2.0
"""Breached-password check using the Have I Been Pwned range API (k-anonymity).

Only the first five characters of the password's SHA-1 leave the server, never the password or the
full hash. The check is off by default (it needs network access) and, when the service cannot be
reached, it lets the password through rather than blocking everyone (`fail_closed=False`).
"""

from __future__ import annotations

import hashlib
import logging
from typing import Protocol

import httpx

log = logging.getLogger("qauth.breach")
HIBP_RANGE = "https://api.pwnedpasswords.com/range/"


class BreachChecker(Protocol):
    async def is_breached(self, password: str) -> bool: ...


class HibpChecker:
    def __init__(
        self,
        client: httpx.AsyncClient | None = None,
        *,
        timeout: float = 3.0,
        fail_closed: bool = False,
        url: str = HIBP_RANGE,
    ) -> None:
        self._client = client
        self._timeout = timeout
        self._fail_closed = fail_closed
        self._url = url

    async def is_breached(self, password: str) -> bool:
        found = await self.lookup(password)
        return self._fail_closed if found is None else found

    async def lookup(self, password: str) -> bool | None:
        """True or False when the service answered; None when it could not be reached."""
        digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]
        try:
            client = self._client or httpx.AsyncClient(timeout=self._timeout)
            try:
                response = await client.get(
                    self._url + prefix, headers={"Add-Padding": "true"}, timeout=self._timeout
                )
                response.raise_for_status()
            finally:
                if self._client is None:
                    await client.aclose()
        except httpx.HTTPError as exc:
            # only the class: the message holds the request URL, which carries the hash prefix
            log.warning("breached-password check unavailable: %s", type(exc).__name__)
            return None
        for line in response.text.splitlines():
            found, _, count = line.partition(":")
            if found.strip().upper() == suffix and count.strip() not in ("", "0"):
                return True  # padding rows have a count of 0
        return False
