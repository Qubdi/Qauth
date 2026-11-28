# SPDX-License-Identifier: Apache-2.0
"""Each pool keeps its own audit log for as long as it chose; QAuth's own follows its settings."""

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, app_in, pool_boss
from http_helpers import Factory, bearer, bootstrap, build
from qauth.audit import Actor
from qauth.errors import AuthError
from qauth.models import INSTANCE_REALM_ID, AuditLog
from qauth.operations.maintenance import run_maintenance


async def row(q, s, realm_id, event="auth.sign_in"):  # type: ignore[no-untyped-def]
    q.audit.write(s, event, actor=Actor("system"), realm_id=realm_id)
    await s.commit()


async def test_each_pool_is_purged_by_its_own_number(
    make_qauth, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(
        oidc_provider_enabled=True, public_url="https://id.example.com", audit_retention_days=365
    )
    async with session_factory() as s:
        short = (await q.realms.create_group(s, "Short")).id
        long = (await q.realms.create_group(s, "Long")).id
        plain = (await q.realms.create_group(s, "Plain")).id
        who = Actor("user", "x")
        await q.audit_retention.set(s, short, 40, actor=who)
        await q.audit_retention.set(s, long, 1000, actor=who)
        assert await q.audit_retention.days(s, short) == 40
        assert await q.audit_retention.days(s, plain) == 365  # the default
        # a row of each pool, then 100 days, then 400 days, later
        for realm in (INSTANCE_REALM_ID, short, long, plain):
            await row(q, s, realm, "marker.old")
        clock.advance(seconds=100 * 86400)
        removed = await q.audit_retention.purge(s)
        events = {(r.realm_id, r.event) for r in (await s.execute(select(AuditLog))).scalars()}
        assert (short, "marker.old") not in events
        assert {
            (INSTANCE_REALM_ID, "marker.old"),
            (long, "marker.old"),
            (plain, "marker.old"),
        } <= events
        clock.advance(seconds=300 * 86400)  # 400 days after the first rows
        await q.audit_retention.purge(s)
        events = {(r.realm_id, r.event) for r in (await s.execute(select(AuditLog))).scalars()}
        assert (INSTANCE_REALM_ID, "marker.old") not in events and (
            plain,
            "marker.old",
        ) not in events
        assert (long, "marker.old") in events  # it chose to keep its log longer
        assert removed >= 1


async def test_the_choice_is_validated_and_can_be_dropped(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url="https://id.example.com")
    async with session_factory() as s:
        realm = (await q.realms.create_group(s, "Suite")).id
        for bad in (0, 29, 3651, True):
            with pytest.raises(AuthError) as err:
                await q.audit_retention.set(s, realm, bad, actor=Actor("system"))  # type: ignore[arg-type]
            assert err.value.code == "invalid_retention"
        with pytest.raises(AuthError):  # QAuth's own follows its settings
            await q.audit_retention.set(s, INSTANCE_REALM_ID, 90, actor=Actor("system"))
        await q.audit_retention.set(s, realm, 90, actor=Actor("system"))
        await q.audit_retention.set(s, realm, None, actor=Actor("system"))
        assert await q.audit_retention.custom(s, realm) is None
        assert await q.audit_retention.overrides(s) == {}


async def test_maintenance_uses_the_pools_number(
    make_qauth, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(
        oidc_provider_enabled=True, public_url="https://id.example.com", audit_retention_days=365
    )
    async with session_factory() as s:
        realm = (await q.realms.create_group(s, "Suite")).id
        await q.audit_retention.set(s, realm, 30, actor=Actor("system"))
        await row(q, s, realm, "marker.old")
        clock.advance(seconds=31 * 86400)
        result = await run_maintenance(q, s)
        assert result["audit_rows"] >= 1
        assert (
            await s.execute(select(AuditLog).where(AuditLog.event == "marker.old"))
        ).scalars().first() is None


async def test_a_pool_admin_sets_it_over_http(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST
    ) as web:
        web.q, web.factory = q, session_factory  # type: ignore[attr-defined]
        await bootstrap(web)
        shop = await app_in(web, "Shop")
        root, boss = await pool_boss(web, shop)
        path = f"/auth/admin/projects/{shop.client_id}/audit-retention"
        assert (await web.get(path, headers=bearer(root))).status_code == 403  # QAuth's admins: no
        first = (await web.get(path, headers=bearer(boss))).json()
        assert first == {"days": 365, "custom": False, "default_days": 365}
        assert (await web.put(path, headers=bearer(boss), json={"days": 10})).status_code == 422
        done = await web.put(path, headers=bearer(boss), json={"days": 2000})
        assert done.json() == {"days": 2000, "custom": True, "default_days": 365}
        back = await web.put(path, headers=bearer(boss), json={"days": None})
        assert back.json()["custom"] is False
        # the change is in the pool's own log
        log = await web.get(f"/auth/admin/projects/{shop.client_id}/audit", headers=bearer(boss))
        assert "audit.retention_changed" in {i["event"] for i in log.json()["items"]}
