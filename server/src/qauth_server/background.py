# SPDX-License-Identifier: Apache-2.0
"""Background work inside the server process: send queued email, deliver audit events, and tidy up.

Each job is safe to run on several replicas at once (the outbox claims rows with SKIP LOCKED, each
sink has a locked cursor, and maintenance is idempotent), so scaling the server needs no extra setup.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Qauth
from qauth.maintenance import run_maintenance

log = logging.getLogger("qauth_server.background")

OUTBOX_EVERY, SINKS_EVERY, MAINTENANCE_EVERY, APP_EVENTS_EVERY = 20.0, 30.0, 6 * 3600.0, 15.0
DOMAINS_EVERY = 3600.0  # each verified domain is looked at again after `domain_recheck_hours`


async def _every(
    name: str, seconds: float, job: Callable[[], Awaitable[None]], stop: asyncio.Event
) -> None:
    while not stop.is_set():
        try:
            await job()
        except Exception:
            log.exception("background job %s failed", name)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=seconds)


class Workers:
    def __init__(self, q: Qauth, factory: async_sessionmaker[AsyncSession]) -> None:
        self.q, self.factory = q, factory
        self._stop = asyncio.Event()
        self._tasks: list[asyncio.Task[None]] = []

    async def _outbox(self) -> None:
        async with self.factory() as session:
            await self.q.email.process(session)

    async def _sinks(self) -> None:
        async with self.factory() as session:
            await self.q.sinks.deliver(session)

    async def _app_events(self) -> None:
        async with self.factory() as session:
            await self.q.app_events.deliver(session)

    async def _domains(self) -> None:
        async with self.factory() as session:
            lost = await self.q.domains.recheck(session)
            if lost:
                log.warning("%d email domain(s) stopped being verified", lost)

    async def _maintenance(self) -> None:
        async with self.factory() as session:
            removed = await run_maintenance(self.q, session)
            log.info("maintenance: %s", removed)

    def start(self) -> None:
        for name, seconds, job in (
            ("outbox", OUTBOX_EVERY, self._outbox),
            ("sinks", SINKS_EVERY, self._sinks),
            ("app-events", APP_EVENTS_EVERY, self._app_events),
            ("domains", DOMAINS_EVERY, self._domains),
            ("maintenance", MAINTENANCE_EVERY, self._maintenance),
        ):
            self._tasks.append(
                asyncio.create_task(_every(name, seconds, job, self._stop), name=name)
            )

    async def stop(self) -> None:
        self._stop.set()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
