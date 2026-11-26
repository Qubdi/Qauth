# SPDX-License-Identifier: Apache-2.0
"""Signing-key rotation per pool: by hand, on a schedule, and the retirement of superseded keys."""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, app_in, pool_boss
from http_helpers import Factory, bearer, bootstrap, build
from qauth.models import INSTANCE_REALM_ID, AuditLog


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def kids(idp, path):  # type: ignore[no-untyped-def]
    return {k["kid"] for k in (await idp.get(path)).json()["keys"]}


async def key_list(idp, realm_id):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        return (await idp.q.key_rotation.status(s, realm_id))["keys"]


def move_clock(idp, by):  # type: ignore[no-untyped-def]
    base = idp.q.clock
    idp.q.clock = lambda: base() + by
    idp.q.keys._clock = idp.q.clock


async def test_a_pool_admin_rotates_and_schedules_their_own_keys(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    root, boss = await pool_boss(idp, shop)
    base = f"/auth/admin/projects/{shop.client_id}/keys"
    first = (await idp.get(base, headers=bearer(boss))).json()
    assert (
        len(first["keys"]) == 1
        and first["keys"][0]["active"]
        and first["rotate_every_days"] is None
    )

    assert (
        await idp.put(f"{base}/schedule", headers=bearer(boss), json={"rotate_every_days": 3})
    ).status_code == 422
    assert (
        await idp.put(f"{base}/schedule", headers=bearer(boss), json={"rotate_every_days": 90})
    ).status_code == 200
    assert (await idp.post(f"{base}/rotate", headers=bearer(boss))).status_code == 204
    now = (await idp.get(base, headers=bearer(boss))).json()
    assert now["rotate_every_days"] == 90 and now["next_rotation"]
    assert sorted(k["active"] for k in now["keys"]) == [
        False,
        True,
    ]  # one signs, the old one is still published
    assert await kids(idp, f"/auth/jwks/{shop.realm_id}") == {k["kid"] for k in now["keys"]}

    async with idp.factory() as s:
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event.like("key.%")))).scalars().all()
        )
    assert {r.event for r in rows} == {"key.schedule_changed", "key.rotated"}
    assert all(r.realm_id == shop.realm_id for r in rows)  # recorded in the pool's own log

    # QAuth's own keys are not the pool admin's to touch, and the pool's are not QAuth's own list
    assert (await idp.get("/auth/admin/keys", headers=bearer(boss))).status_code == 403
    ours = (await idp.get("/auth/admin/keys", headers=bearer(root))).json()
    assert {k["kid"] for k in ours["keys"]}.isdisjoint({k["kid"] for k in now["keys"]})


async def test_scheduled_rotation_and_retirement_run_in_maintenance(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    plain = await app_in(idp, "Plain")  # never given a schedule
    _root, boss = await pool_boss(idp, shop)
    for realm in (shop.realm_id, plain.realm_id):
        await idp.get(f"/auth/jwks/{realm}")  # each pool makes its first key
    base = f"/auth/admin/projects/{shop.client_id}/keys"
    await idp.put(f"{base}/schedule", headers=bearer(boss), json={"rotate_every_days": 30})
    first = {k["kid"] for k in (await idp.get(base, headers=bearer(boss))).json()["keys"]}

    async with idp.factory() as s:
        assert (await idp.q.key_rotation.run_due(s)) == {"keys_rotated": 0, "keys_retired": 0}
    move_clock(idp, timedelta(days=31))
    async with idp.factory() as s:
        assert (await idp.q.key_rotation.run_due(s)) == {"keys_rotated": 1, "keys_retired": 0}
    keys = await key_list(idp, shop.realm_id)
    assert len(keys) == 2 and not first & {k["kid"] for k in keys if k["active"]}
    assert (
        len((await idp.get(f"/auth/jwks/{plain.realm_id}")).json()["keys"]) == 1
    )  # unscheduled: untouched

    move_clock(idp, timedelta(days=2))  # past the grace: the superseded key is retired
    async with idp.factory() as s:
        assert (await idp.q.key_rotation.run_due(s))["keys_retired"] == 1
    after = await key_list(idp, shop.realm_id)
    assert len(after) == 1 and after[0]["active"]
    assert first.isdisjoint(await kids(idp, f"/auth/jwks/{shop.realm_id}"))
    async with idp.factory() as s:
        events = {
            r.event
            for r in (
                await s.execute(select(AuditLog).where(AuditLog.realm_id == shop.realm_id))
            ).scalars()
        }
    assert {"key.rotated", "key.retired"} <= events
    assert INSTANCE_REALM_ID != shop.realm_id


async def test_retired_keys_lose_their_secret(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-391: a retired key is never loaded again, so its encrypted private part is dropped, both
    at retirement and (for keys retired earlier) by maintenance."""
    from qauth.models import SigningKey
    from qauth.operations.maintenance import run_maintenance

    await bootstrap(idp)
    async with idp.factory() as s:
        old = await idp.q.keys.ring(s)
        old_kid = old.active
        await idp.q.keys.rotate(s)
        await idp.q.keys.retire(s, old_kid)
        row = await s.get(SigningKey, old_kid)
        assert row is not None and row.retired_at is not None and row.private_enc == ""
        # a key retired before this fix still holds its secret until maintenance runs
        row.private_enc = "stale"
        await s.commit()
        removed = await run_maintenance(idp.q, s)
        assert removed["retired_key_secrets"] == 1
        await s.refresh(row)
        assert row.private_enc == ""
