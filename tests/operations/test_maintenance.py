# SPDX-License-Identifier: Apache-2.0
"""Maintenance removes what has been dead for a while."""

import uuid
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.models import (
    ApiToken,
    AuthSession,
    EmailToken,
    Invitation,
    ScimToken,
)
from qauth.operations.maintenance import run_maintenance

PW = "Correct-horse-battery-9"
Factory = async_sessionmaker[AsyncSession]


# ---- DB-003 / DB-004: maintenance ----


async def test_maintenance_removes_what_has_been_dead_for_a_while(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    q = make_qauth(expired_retention_days=30, idle_timeout=86400)
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        now = clock()
        long_ago, recent = now - timedelta(days=40), now - timedelta(days=5)
        soon = now + timedelta(days=9)

        def sess(seen=now, **kw):  # type: ignore[no-untyped-def]
            return AuthSession(
                id=uuid.uuid4(), user_id=user.id, sv=0, created_at=long_ago, last_seen_at=seen, **kw
            )

        s.add_all(
            [
                sess(revoked_at=long_ago),  # gone
                sess(revoked_at=recent),  # kept for support
                sess(expires_at=long_ago),  # gone
                sess(seen=now - timedelta(days=40)),  # idle for ages: gone
                sess(),  # live
                EmailToken(user_id=user.id, purpose="reset_password", token_hash="h1",
                           expires_at=long_ago, created_at=long_ago),
                EmailToken(user_id=user.id, purpose="reset_password", token_hash="h2",
                           expires_at=soon, created_at=now),
                EmailToken(user_id=user.id, purpose="verify_email", token_hash="h3",
                           expires_at=soon, used_at=long_ago, created_at=long_ago),
                ApiToken(user_id=user.id, name="old", prefix="qa1", token_hash="t1",
                         expires_at=long_ago, created_at=long_ago),
                ApiToken(user_id=user.id, name="revoked", prefix="qa2", token_hash="t2",
                         revoked_at=long_ago, created_at=long_ago),
                ApiToken(user_id=user.id, name="live", prefix="qa3", token_hash="t3",
                         expires_at=soon, created_at=now),
                Invitation(token_hash="i1", expires_at=long_ago, created_at=long_ago),
                Invitation(token_hash="i2", revoked_at=long_ago, expires_at=soon,
                           created_at=long_ago),
                Invitation(token_hash="i3", expires_at=soon, created_at=now),
                ScimToken(realm_id=uuid.uuid4(), name="old", token_hash="s1",
                          revoked_at=long_ago, created_at=long_ago),
                ScimToken(realm_id=uuid.uuid4(), name="live", token_hash="s2", created_at=now),
            ]
        )  # fmt: skip
        await s.commit()

        removed = await run_maintenance(q, s)
        assert removed["dead_sessions"] == 3
        assert removed["spent_email_tokens"] == 2
        assert removed["dead_api_tokens"] == 2
        assert removed["old_invitations"] == 2
        assert removed["revoked_scim_tokens"] == 1

        async def count(model):  # type: ignore[no-untyped-def]
            return (await s.execute(select(func.count()).select_from(model))).scalar_one()

        assert await count(AuthSession) == 2  # the recently revoked one and the live one
        assert await count(EmailToken) == 1
        assert await count(ApiToken) == 1
        assert await count(Invitation) == 1
        assert await count(ScimToken) == 1


async def test_a_failing_step_does_not_block_the_steps_after_it(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, monkeypatch
) -> None:
    """SRV-099: the first failing step is reported, and key rotation still runs."""
    q = make_qauth()
    ran: list[str] = []

    async def boom(session):  # type: ignore[no-untyped-def]
        raise RuntimeError("purge failed")

    async def due(session):  # type: ignore[no-untyped-def]
        ran.append("rotation")
        return {}

    monkeypatch.setattr(q.audit_retention, "purge", boom)
    monkeypatch.setattr(q.key_rotation, "run_due", due)
    async with session_factory() as s:
        removed = await run_maintenance(q, s)
    assert removed["failed:audit_rows"] == 1 and "audit_rows" not in removed
    assert ran == ["rotation"] and "dead_sessions" in removed
