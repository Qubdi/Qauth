# SPDX-License-Identifier: Apache-2.0
"""Background work inside the server process: send queued email, deliver audit events, and tidy up.

Each job is safe to run on several replicas at once (the outbox claims rows with SKIP LOCKED, each
sink has a locked cursor, and maintenance is idempotent). On a replicated instance
(`QAUTH_REPLICATED`) the copies also take turns: each job tick is claimed through the shared store
(Redis), so one copy runs it and the others skip it, instead of every copy doing the same work.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Qauth
from qauth.operations.maintenance import run_maintenance

log = logging.getLogger("qauth_server.background")

OUTBOX_EVERY, SINKS_EVERY, MAINTENANCE_EVERY, APP_EVENTS_EVERY = 5.0, 30.0, 6 * 3600.0, 15.0
DOMAINS_EVERY = 3600.0  # each verified domain is looked at again after `domain_recheck_hours`
STOP_GRACE = 5.0  # seconds a job that is mid-send gets to finish when the workers stop


async def _every(
    name: str,
    seconds: float,
    job: Callable[[], Awaitable[None]],
    stop: asyncio.Event,
    turn: Callable[[], Awaitable[bool]] | None = None,
) -> None:
    while not stop.is_set():
        try:
            if turn is None or await turn():
                await job()
        except Exception:
            log.exception("background job %s failed", name)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=seconds)


class Workers:
    def __init__(
        self, q: Qauth, factory: async_sessionmaker[AsyncSession], *, take_turns: bool = False
    ) -> None:
        self.q, self.factory = q, factory
        self.take_turns = take_turns  # several copies: one runs each tick (see the module note)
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

    def _turn(self, name: str, seconds: float) -> Callable[[], Awaitable[bool]] | None:
        """True for the copy that gets to run this tick of a job. The claim lasts a little less than
        the interval, so the next tick is free for whichever copy wakes first. Without Redis in
        reach the claim falls back to Postgres, which every copy shares as well."""
        if not self.take_turns:
            return None
        ttl = max(1, int(seconds * 0.8))

        async def mine() -> bool:
            async with self.factory() as session:
                won = await self.q.stores.ephemeral.claim(
                    session, f"job:{name}", ttl=ttl, now=self.q.clock()
                )
                await session.commit()
                return won

        return mine

    def start(self) -> None:
        for name, seconds, job in (
            ("outbox", OUTBOX_EVERY, self._outbox),
            ("sinks", SINKS_EVERY, self._sinks),
            ("app-events", APP_EVENTS_EVERY, self._app_events),
            ("domains", DOMAINS_EVERY, self._domains),
            ("maintenance", MAINTENANCE_EVERY, self._maintenance),
        ):
            self._tasks.append(
                asyncio.create_task(
                    _every(name, seconds, job, self._stop, self._turn(name, seconds)), name=name
                )
            )

    async def stop(self) -> None:
        self._stop.set()
        # let a job that is mid-send finish (briefly) before cancelling what is left
        _, pending = (
            await asyncio.wait(self._tasks, timeout=STOP_GRACE) if self._tasks else (set(), set())
        )
        for task in pending:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
