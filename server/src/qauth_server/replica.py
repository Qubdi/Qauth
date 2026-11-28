# SPDX-License-Identifier: Apache-2.0
"""A read replica for the heavy read-only admin queries (reports, the activity log, /metrics).

Only those go to the replica: they only read, they are the expensive ones, and a few seconds of lag
does no harm. Everything that signs in, refreshes, revokes, checks a session (which also notes the
time it was last used) or changes anything stays on the primary, and so does the signing key table
(it is cached in memory, so a replica would add nothing).

The replica must not be trusted blindly, so a heartbeat measures it. One copy writes the current time to
the primary every `INTERVAL` seconds (a single row); every copy reads that row from the replica. If the
replica is unreachable, or the row it holds is older than `max_lag` seconds, or there is none yet, the
reads go to the primary instead, and they come back to the replica when it has caught up. Nothing is
ever served from a replica that is known to be behind. This measures real lag whatever the replication
technology is, and whether or not the primary is busy.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Qauth
from qauth.models import InstanceSetting

log = logging.getLogger("qauth_server.replica")

KEY = "replica_heartbeat"
INTERVAL = 2.0  # seconds between beats and between probes


class ReplicaMonitor:
    def __init__(
        self,
        q: Qauth,
        primary: async_sessionmaker[AsyncSession],
        replica: async_sessionmaker[AsyncSession],
        *,
        max_lag: float,
        take_turns: bool = False,
        clock: Callable[[], float] = time.time,
        interval: float = INTERVAL,
    ) -> None:
        self.q, self.primary, self.replica = q, primary, replica
        self.max_lag, self.take_turns, self.clock, self.interval = (
            max_lag,
            take_turns,
            clock,
            interval,
        )
        self.state = "starting"  # starting | ok | lagging | down
        self.lag: float | None = None
        self._tasks: list[asyncio.Task[None]] = []
        # SRV-063: (heartbeat value, this host's clock when it first reached the replica, lag it already had)
        self._seen: tuple[float, float, float] | None = None

    def _lag_of(self, at: float) -> float:
        """How stale the replica is, without comparing the clocks of two hosts. The writer's
        timestamp is only an identifier: lag is how long, by this host's own clock, the replica has
        shown the same one (a healthy replica shows a new one every beat). A value seen for the
        first time is judged by the old wall-clock difference (so a replica that is hours stale at
        startup is not trusted); a clock skew then only delays trust until the next beat."""
        now = self.clock()
        if self._seen is None or self._seen[0] != at:
            # a change we watched happen arrived just now; a first sight carries its own age
            base = 0.0 if self._seen is not None else max(0.0, now - at)
            self._seen = (at, now, base)
            return base
        return self._seen[2] + max(0.0, now - self._seen[1])

    # ---- which database a read goes to ----

    @property
    def healthy(self) -> bool:
        return self.state == "ok"

    def factory(self) -> async_sessionmaker[AsyncSession]:
        return self.replica if self.healthy else self.primary

    def status(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "lag_seconds": None if self.lag is None else round(self.lag, 1),
            "max_lag_seconds": self.max_lag,
        }

    # ---- the heartbeat ----

    async def beat(self) -> None:
        """Write the time to the primary. With several copies one does it per tick (they take turns)."""
        if self.take_turns:
            async with self.primary() as session:
                won = await self.q.stores.ephemeral.claim(
                    session,
                    "job:replica-heartbeat",
                    ttl=max(1, int(self.interval * 0.8)),
                    now=self.q.clock(),
                )
                await session.commit()
            if not won:
                return
        async with self.primary() as session:
            row = await session.get(InstanceSetting, KEY)
            if row is None:
                session.add(InstanceSetting(key=KEY, value={"at": self.clock()}))
            else:
                row.value = {"at": self.clock()}
            try:
                await session.commit()
            except (
                IntegrityError
            ):  # two copies made the first row at the same moment: the next beat updates it
                await session.rollback()

    async def probe(self) -> None:
        """Read the heartbeat from the replica and decide whether reads may go there."""
        try:
            async with self.replica() as session:
                row = await session.get(InstanceSetting, KEY)
        except Exception as exc:  # noqa: BLE001 - any failure means "not usable"
            if self.state != "down":
                log.warning(
                    "the read replica is not reachable (%s): reads use the primary",
                    type(exc).__name__,
                )
            self.state, self.lag = "down", None
            return
        at = row.value.get("at") if row is not None and isinstance(row.value, dict) else None
        if not isinstance(at, int | float):
            self.state, self.lag = "starting", None  # no heartbeat has reached it yet
            return
        self.lag = self._lag_of(float(at))
        state = "ok" if self.lag <= self.max_lag else "lagging"
        if state != self.state and self.state in ("ok", "lagging"):
            log.warning(
                "the read replica is %s (%.1f s behind, limit %.0f s): reads use %s",
                state,
                self.lag,
                self.max_lag,
                "the replica" if state == "ok" else "the primary",
            )
        self.state = state

    # ---- running ----

    async def _every(self, job: Callable[[], Any]) -> None:
        while True:
            try:
                await job()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                log.warning("replica %s failed: %s", job.__name__, type(exc).__name__)
            await asyncio.sleep(self.interval)

    def start(self) -> None:
        self._tasks = [
            asyncio.create_task(self._every(self.beat), name="replica-beat"),
            asyncio.create_task(self._every(self.probe), name="replica-probe"),
        ]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
