# SPDX-License-Identifier: Apache-2.0
"""Audit Low fix SRV-047: the session cap is counted under a lock on the person's row."""

from qauth import RequestContext
from qauth.models import AuthSession  # noqa: F401  (documents what is being counted)

PW = "Correct-horse-battery-9"


async def test_start_session_locks_the_user_row_when_capped(make_qauth, session_factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(max_sessions=2)
    async with session_factory() as s:
        user = await q.accounts.create_user(s, email="ann@example.com", password=PW, must_change_password=False)
        locked: list[bool] = []
        real = s.execute

        async def execute(stmt, *a, **kw):  # type: ignore[no-untyped-def]
            if getattr(stmt, "_for_update_arg", None) is not None:
                locked.append(True)
            return await real(stmt, *a, **kw)

        s.execute = execute  # type: ignore[method-assign]
        await q.sessions.start_session(s, user, RequestContext(ip="198.51.100.1"), method="password")
        assert locked
