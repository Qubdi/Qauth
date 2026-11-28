# SPDX-License-Identifier: Apache-2.0
"""Telling the other copies of the server that something they remember has changed.

Each copy keeps a few things in memory for a short time (the websites apps allow, roles an
administrator defined, the signing keys). Without this, a change made through one copy reaches the
others when their caches expire, 10 to 60 seconds later. With a bus between the copies (Redis
pub/sub, which a replicated instance always has), the copy that made the change says so after it has
committed, and every other copy forgets that cache at once and reads it again on its next use.

The announcement is best effort. If it is lost (Redis restarting, a copy not listening yet) the
cache's own expiry time still applies, so a lost message costs time, never correctness. A copy that
(re)connects forgets everything once, in case it missed something.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .app import Qauth

log = logging.getLogger("qauth.invalidation")

# what can be announced, and what each copy forgets
ORIGINS, ROLES, KEYS = "origins", "roles", "keys"


class Invalidation:
    def __init__(self, q: Qauth) -> None:
        self.q = q
        self.instance = uuid.uuid4().hex[:12]  # tells a copy which messages are its own
        self._handlers: dict[str, list[Callable[[], None]]] = {}
        self.listening = False

    def on(self, name: str, handler: Callable[[], None]) -> None:
        self._handlers.setdefault(name, []).append(handler)

    def _forget(self, name: str) -> None:
        for handler in self._handlers.get(name, []):
            handler()

    async def announce(self, name: str) -> None:
        """This copy forgets `name` now, and every other copy is told to. Call it after the change
        is committed, so a copy that reads again sees the new state."""
        self._forget(name)
        bus = self.q.stores.bus
        if bus is None:
            return
        try:
            await bus.publish(f"{self.instance}|{name}")
        except Exception as exc:  # noqa: BLE001 - the expiry times are the fallback
            log.warning("could not announce %s to the other copies: %s", name, type(exc).__name__)

    async def listen(self) -> None:
        """Run until cancelled: forget what other copies announce. Reconnects with a short pause."""
        bus = self.q.stores.bus
        if bus is None:
            return
        pause = 1.0
        while True:
            try:
                async for message in bus.subscribe():
                    self.listening = True  # a bus may send "" once it is subscribed (SRV-107)
                    pause = 1.0
                    if not message:
                        continue
                    sender, _, name = message.partition("|")
                    if sender != self.instance:
                        self._forget(name)
            except asyncio.CancelledError:
                self.listening = False
                raise
            except Exception as exc:  # noqa: BLE001
                log.warning(
                    "listening for changes from the other copies stopped: %s", type(exc).__name__
                )
            self.listening = False
            with contextlib.suppress(Exception):
                for name in list(self._handlers):  # a message may have been missed while away
                    self._forget(name)
            await asyncio.sleep(pause)
            pause = min(pause * 2, 10.0)
