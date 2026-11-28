# SPDX-License-Identifier: Apache-2.0
"""A directory turning a person off ends their sessions, as docs/PROVISIONING.md promises."""

import httpx
import pytest
from test_scim import BASE, auth, key

from flows import ISSUER_HOST
from http_helpers import Factory, bearer, bootstrap, build, make_user, signed_in


@pytest.fixture
async def c(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST
    ) as client:
        client.q, client.factory = q, session_factory  # type: ignore[attr-defined]
        yield client


async def test_scim_disable_ends_an_existing_session(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    root = await signed_in(c)
    token = await key(c, root)
    ann = await make_user(c, "ann@example.com", must_change_password=False)
    ann_token = await signed_in(c, "ann@example.com")
    assert (await c.get("/auth/me", headers=bearer(ann_token))).status_code == 200

    off = await c.patch(
        f"{BASE}/Users/{ann.id}",
        headers=auth(token),
        json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
    )
    assert off.status_code == 200 and off.json()["active"] is False
    assert (await c.get("/auth/me", headers=bearer(ann_token))).status_code == 401
