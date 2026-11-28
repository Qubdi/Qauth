# SPDX-License-Identifier: Apache-2.0
"""Audit Low fix SRV-047: the session cap is counted under a lock on the person's row."""

from qauth import RequestContext
from qauth.models import AuthSession  # noqa: F401  (documents what is being counted)

PW = "Correct-horse-battery-9"


async def test_start_session_locks_the_user_row_when_capped(make_qauth, session_factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(max_sessions=2)
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        locked: list[bool] = []
        real = s.execute

        async def execute(stmt, *a, **kw):  # type: ignore[no-untyped-def]
            if getattr(stmt, "_for_update_arg", None) is not None:
                locked.append(True)
            return await real(stmt, *a, **kw)

        s.execute = execute  # type: ignore[method-assign]
        await q.sessions.start_session(
            s, user, RequestContext(ip="198.51.100.1"), method="password"
        )
        assert locked


async def test_the_no_enrollment_answer_is_remembered_but_a_promotion_forgets_it(
    make_qauth, session_factory
) -> None:  # type: ignore[no-untyped-def]
    """SRV-046: a person who owes nothing costs the role queries once, not on every request."""
    q = make_qauth(mfa_admins_required=True, mfa_required_roles=("admin",))
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        queries = 0
        real = q.accounts._owes_enrollment

        async def counting(session, u):  # type: ignore[no-untyped-def]
            nonlocal queries
            queries += 1
            return await real(session, u)

        q.accounts._owes_enrollment = counting  # type: ignore[method-assign]
        for _ in range(4):
            assert await q.accounts.mfa_enrollment_required(s, user) is False
        assert queries == 1
        q.accounts.forget_enrollment(user.id)  # what every promotion does (start_mfa_grace)
        assert await q.accounts.mfa_enrollment_required(s, user) is False
        assert queries == 2
