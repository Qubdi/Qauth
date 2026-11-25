# SPDX-License-Identifier: Apache-2.0
"""T12: remembered sign-in addresses age out once the window has passed."""

from sqlalchemy import func, select

from http_helpers import PW, Factory
from qauth import RequestContext
from qauth.models import KnownAddress
from qauth.operations.maintenance import run_maintenance


async def test_T12_known_addresses_are_purged_after_the_window(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async def count(s) -> int:  # type: ignore[no-untyped-def]
        return (await s.execute(select(func.count()).select_from(KnownAddress))).scalar_one()

    async with session_factory() as s:
        await q.accounts.create_user(
            s, email="a@example.com", password=PW, must_change_password=False
        )
        for i in range(3):
            await q.sessions.login(
                s, email="a@example.com", password=PW, ctx=RequestContext(ip=f"203.0.113.{i}")
            )
        assert await count(s) == 3
        await run_maintenance(q, s)
        assert await count(s) == 3  # inside the window nothing goes
        clock.advance(days=q.config.known_address_days + 1)
        await run_maintenance(q, s)
        assert await count(s) == 0
