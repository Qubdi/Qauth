# SPDX-License-Identifier: Apache-2.0
"""Audit Low fixes: DB-062 and DB-063 (no pooled connection held through outbound calls)."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from fake_idp import FakeIdp
from http_helpers import Factory
from qauth.batching import release_connection
from qauth.models import User

HOME = __import__("qauth").RequestContext(ip="198.51.100.1", user_agent="UA")


async def test_release_connection_ends_a_clean_transaction_and_spares_pending_work(
    session_factory: Factory,
) -> None:
    async with session_factory() as s:
        await s.execute(select(User))
        assert s.in_transaction()
        await release_connection(s)
        assert not s.in_transaction()
        s.add(
            User(
                email="a@example.com",
                created_at=__import__("datetime").datetime.now(__import__("datetime").UTC),
            )
        )
        await release_connection(s)  # pending work: not committed behind the caller's back
        assert s.new


async def test_the_sso_callback_holds_no_transaction_during_idp_calls(
    make_qauth, clock, session_factory: Factory
) -> None:
    q = make_qauth(public_url="https://app.example.com", allow_private_idp=True)
    fake = FakeIdp()
    fake.now = clock().timestamp()
    busy: list[bool] = []
    holder: dict[str, AsyncSession] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        busy.append(holder["s"].in_transaction())
        return fake.handler(request)

    q.sso.client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))
    async with session_factory() as s:
        holder["s"] = s
        await q.sso.create_provider(
            s,
            slug="corp",
            label="Company",
            issuer=FakeIdp.issuer,
            client_id="qauth-client",
            client_secret="idp-client-secret",
        )
        _, invite = await q.invitations.create(
            s, role="member", scope_type="workspace", scope_id="w"
        )
        url, cookie = await q.sso.begin_login(s, "corp", invite=invite)
        code = fake.authorize(url, sub="u1", email="ann@example.com", verified=True)
        state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
        busy.clear()  # only the callback counts
        q.sso._discovery.clear()
        q.sso._jwks.clear()
        result = await q.sso.handle_callback(
            s, "corp", code=code, state=state, state_cookie=cookie, ctx=HOME
        )
    assert result.kind == "login"
    assert len(busy) >= 3 and not any(busy)  # discovery, token exchange, key set
