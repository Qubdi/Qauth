# SPDX-License-Identifier: Apache-2.0
"""Audit Low fixes: SRV-042 (closed sign-up spares pool invitations), SRV-302 (no breach lookup
for an unknown invitation token)."""

import httpx
import pytest

from flows import ISSUER_HOST, app_in, group
from http_helpers import PW, Factory, build
from qauth.email import MemoryMailer


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST, mailer=MemoryMailer())
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def test_closed_instance_signup_still_takes_pool_invitations(idp) -> None:  # type: ignore[no-untyped-def]
    realm = await group(idp)
    one = await app_in(idp, "One", realm)
    async with idp.factory() as s:
        await idp.q.signup.update(s, mode="closed")
        _, pool_tok = await idp.q.invitations.create(s, project=one.client_id)
        _, inst_tok = await idp.q.invitations.create(s)
    body = {"email": "a@example.com", "password": PW}
    assert (await idp.post("/auth/register", json={**body, "token": inst_tok})).status_code == 403
    r = await idp.post("/auth/register", json={**body, "token": pool_tok})
    assert r.status_code == 201, r.text


async def test_unknown_invitation_token_never_reaches_the_breach_lookup(idp) -> None:  # type: ignore[no-untyped-def]
    calls: list[str] = []

    class Checker:
        async def is_breached(self, password: str) -> bool:
            calls.append(password)
            return False

    idp.q.breach_checker = Checker()
    async with idp.factory() as s:
        await idp.q.signup.update(s, mode="open")
    r = await idp.post(
        "/auth/register", json={"token": "no-such-token", "email": "a@example.com", "password": PW}
    )
    assert r.status_code >= 400 and calls == []
