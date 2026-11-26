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
