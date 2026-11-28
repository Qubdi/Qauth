# SPDX-License-Identifier: Apache-2.0
"""Low findings: SRV-369 (concurrent add_member), SRV-372 (instance assurance report),
SRV-373 (sign-up domains)."""

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, app_in
from http_helpers import Factory, bearer, bootstrap, build, pool_user, signed_in
from qauth.identity.signup import SignupService
from qauth.models import ProjectMember


@pytest.fixture
async def c(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST
    ) as client:
        client.q, client.factory = q, session_factory  # type: ignore[attr-defined]
        yield client


async def test_adding_a_member_who_just_appeared_is_not_an_error(c) -> None:  # type: ignore[no-untyped-def]
    """SRV-369: the row a racing request made is found, not collided with."""
    await bootstrap(c)
    app = await app_in(c, "Shop")
    async with c.factory() as s:
        user = await c.q.accounts.create_user(
            s, email="a@shop.example.com", password="Correct-horse-battery-9", realm_id=app.realm_id
        )
        # the other request's insert lands after ours looked and found nothing
        real_get = s.get
        calls = {"n": 0}

        async def get(entity, ident, **kw):  # type: ignore[no-untyped-def]
            if entity is ProjectMember and calls["n"] == 0:
                calls["n"] += 1
                s.add(
                    ProjectMember(
                        user_id=user.id,
                        client_id=app.client_id,
                        is_admin=False,
                        created_at=c.q.clock(),
                    )
                )
                await s.flush()
                return None
            return await real_get(entity, ident, **kw)

        s.get = get  # type: ignore[method-assign]
        assert await c.q.projects.add_member(s, app.client_id, user.id) is False
        s.get = real_get  # type: ignore[method-assign]
        rows = (
            (await s.execute(select(ProjectMember).where(ProjectMember.user_id == user.id)))
            .scalars()
            .all()
        )
        assert len(rows) == 1


async def test_the_instance_report_counts_only_its_own_sessions(c) -> None:  # type: ignore[no-untyped-def]
    """SRV-372"""
    await bootstrap(c)
    await pool_user(c, "p@pool.example.com", must_change_password=False)
    admin = await signed_in(c)
    # a pool person's live session: the instance report must not count it as QAuth's own
    async with c.factory() as s:
        from qauth.models import AuthSession, User

        pool_person = (
            await s.execute(select(User).where(User.email == "p@pool.example.com"))
        ).scalar_one()
        s.add(
            AuthSession(
                user_id=pool_person.id,
                aal=1,
                sv=1,
                created_at=c.q.clock(),
                last_seen_at=c.q.clock(),
                expires_at=None,
            )
        )
        await s.commit()
    rep = (await c.get("/auth/admin/reports?days=7", headers=bearer(admin))).json()
    assert rep["assurance"]["sessions"] == 1 and rep["assurance"]["aal1"] == 1


def test_signup_domains_lose_a_trailing_dot() -> None:  # SRV-373
    assert SignupService._domains(["@Acme.com.", " acme.com", ""]) == ["acme.com"]
