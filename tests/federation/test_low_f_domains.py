# SPDX-License-Identifier: Apache-2.0
"""Audit Low fix SRV-091: tracking a domain another request just inserted is not an error."""

import httpx
import pytest
from sqlalchemy import func, select

from flows import ISSUER_HOST, group
from http_helpers import Factory, build
from qauth.email import MemoryMailer
from qauth.models import PoolDomain


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST, mailer=MemoryMailer())
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def test_track_survives_a_row_inserted_in_between(idp) -> None:  # type: ignore[no-untyped-def]
    realm = await group(idp)
    async with idp.factory() as s:
        await idp.q.domains.track(s, realm, ["acme.com"])
        await s.commit()
        real = s.execute
        calls = 0

        async def stale(stmt, *a, **kw):  # type: ignore[no-untyped-def]
            nonlocal calls
            calls += 1
            if calls == 1:  # the "have" read happened before the other request's insert

                class Empty:
                    def scalars(self):  # type: ignore[no-untyped-def]
                        return iter(())

                return Empty()
            return await real(stmt, *a, **kw)

        s.execute = stale  # type: ignore[method-assign]
        await idp.q.domains.track(s, realm, ["acme.com", "new.example"])
        s.execute = real  # type: ignore[method-assign]
        await s.commit()
        count = (await s.execute(select(func.count()).select_from(PoolDomain))).scalar()
    assert count == 2


async def test_verify_is_limited_per_domain(idp) -> None:  # type: ignore[no-untyped-def]
    """SRV-071: a flood of verify calls stops making DNS lookups."""
    from qauth.errors import AuthError
    from qauth.federation.domains import VERIFY_TRIES

    realm = await group(idp)
    lookups = 0

    async def dns(name):  # type: ignore[no-untyped-def]
        nonlocal lookups
        lookups += 1
        return []

    idp.q.domains.lookup = dns
    async with idp.factory() as s:
        await idp.q.domains.track(s, realm, ["acme.com"])
        idp.q.domains.listed = lambda session, r: _listed()  # type: ignore[method-assign]
        for _ in range(VERIFY_TRIES + 3):
            try:
                await idp.q.domains.verify(s, realm, "acme.com")
            except AuthError as exc:
                last = exc
        assert last.code == "rate_limited" and last.status == 429
    assert lookups == VERIFY_TRIES


async def _listed():  # type: ignore[no-untyped-def]
    return {"acme.com": ["sign-up"]}
