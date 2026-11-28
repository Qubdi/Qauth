# SPDX-License-Identifier: Apache-2.0
"""Each pool signs with its own keys and publishes its own key set, and the audit log of one pool is
not readable from another."""

import uuid

import httpx
import jwt
import pytest
from sqlalchemy import select

from flows import (
    ISSUER,
    ISSUER_HOST,
    app_in,
    get_code,
    issuer_for,
    person,
    sign_in_here,
    token,
    verify_id_token,
)
from http_helpers import PW, Factory, bearer, bootstrap, build, login, signed_in
from qauth.audit import CATEGORIES
from qauth.errors import InvalidToken
from qauth.models import INSTANCE_REALM_ID, AuditLog


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def kids(idp, path):  # type: ignore[no-untyped-def]
    r = await idp.get(path)
    assert r.status_code == 200, (path, r.text)
    return [k["kid"] for k in r.json()["keys"]]


# ---- signing keys ----


async def test_each_pool_has_its_own_key_set(idp) -> None:  # type: ignore[no-untyped-def]
    shop, docs = await app_in(idp, "Shop"), await app_in(idp, "Docs")
    own = set(await kids(idp, "/auth/jwks"))
    a = set(await kids(idp, f"/auth/jwks/{shop.realm_id}"))
    b = set(await kids(idp, f"/auth/jwks/{docs.realm_id}"))
    assert own and a and b and not (own & a) and not (own & b) and not (a & b)
    assert set(await kids(idp, f"/auth/jwks/{INSTANCE_REALM_ID}")) == own
    assert (await idp.get(f"/auth/jwks/{uuid.uuid4()}")).status_code == 404  # no key for nothing


async def test_a_pool_persons_token_is_signed_by_their_pools_key(idp) -> None:  # type: ignore[no-untyped-def]
    shop = await app_in(idp, "Shop")
    await person(idp, "ann@example.com", shop.realm_id)
    r = await login(idp, "ann@example.com", client_id=shop.client_id)
    access = r.json()["access_token"]
    kid = jwt.get_unverified_header(access)["kid"]
    assert jwt.decode(access, options={"verify_signature": False})["rlm"] == str(shop.realm_id)
    assert kid in await kids(idp, f"/auth/jwks/{shop.realm_id}")
    assert kid not in await kids(idp, "/auth/jwks")
    assert (await idp.get("/auth/me", headers=bearer(access))).status_code == 200


async def test_a_key_only_signs_for_its_own_pool(idp) -> None:  # type: ignore[no-untyped-def]
    shop, docs = await app_in(idp, "Shop"), await app_in(idp, "Docs")
    async with idp.factory() as s:
        keys = idp.q.keys
        shop_ring = await keys.ring(s, shop.realm_id)
        docs_ring = await keys.ring(s, docs.realm_id)
        own_ring = await keys.ring(s)
        good = keys.issue(shop_ring, sub="u", typ="access", ttl=600)
        claims = jwt.decode(good, options={"verify_signature": False})
        assert (await keys.verify(s, good, typ="access"))["rlm"] == str(shop.realm_id)

        def sign(ring, body):  # type: ignore[no-untyped-def]
            return jwt.encode(
                body, ring.keys[ring.active], algorithm="EdDSA", headers={"kid": ring.active}
            )

        bad = (
            sign(shop_ring, {**claims, "rlm": str(docs.realm_id)}),  # claims another pool
            sign(own_ring, claims),  # QAuth's own key vouching for a pool
            sign(docs_ring, {k: v for k, v in claims.items() if k != "rlm"}),  # a pool key, no pool
        )
        for forged in bad:
            with pytest.raises(InvalidToken):
                await keys.verify(s, forged, typ="access")


async def test_rotating_one_pools_key_leaves_the_others(idp) -> None:  # type: ignore[no-untyped-def]
    shop, docs = await app_in(idp, "Shop"), await app_in(idp, "Docs")
    async with idp.factory() as s:
        keys = idp.q.keys
        docs_before = (await keys.ring(s, docs.realm_id)).active
        old = (await keys.ring(s, shop.realm_id)).active
        new = await keys.rotate(s, shop.realm_id)
        assert new != old and (await keys.ring(s, shop.realm_id)).active == new
        assert old in (await keys.ring(s, shop.realm_id)).keys  # still verifies until retired
        assert (await keys.ring(s, docs.realm_id)).active == docs_before
        assert set(await keys.realms_with_keys(s)) >= {shop.realm_id, docs.realm_id}


async def test_an_apps_id_token_names_its_pool_as_issuer_and_discovery_matches(idp) -> None:  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        shop, secret = await idp.q.oidc.create_client(
            s,
            name="Shop",
            redirect_uris=["https://shop.example.com/callback"],
            scopes=["openid", "email", "roles"],
        )
        await idp.q.projects.update(s, shop.client_id, access="everyone")
    doc = (
        await idp.get(f"/auth/oidc/realms/{shop.realm_id}/.well-known/openid-configuration")
    ).json()
    assert doc["issuer"] == f"{ISSUER}/realms/{shop.realm_id}"
    assert doc["jwks_uri"].endswith(f"/auth/jwks/{shop.realm_id}")
    plain = (await idp.get("/auth/oidc/.well-known/openid-configuration")).json()
    assert plain["issuer"] == ISSUER and plain["jwks_uri"].endswith("/auth/jwks")
    idp.last_client = shop.client_id
    idp.group_realm = shop.realm_id  # sign_in_here makes the person in this app's pool
    await sign_in_here(idp)
    body = (await token(idp, shop, secret, await get_code(idp, shop.client_id))).json()
    claims = verify_id_token(idp, body["id_token"], shop.client_id)
    assert claims["iss"] == issuer_for(shop.realm_id)
    kid = jwt.get_unverified_header(body["id_token"])["kid"]
    assert kid in await kids(idp, f"/auth/jwks/{shop.realm_id}")


# ---- audit ----


async def test_audit_rows_belong_to_the_pool_they_are_about(idp) -> None:  # type: ignore[no-untyped-def]
    shop = await app_in(idp, "Shop")
    await person(idp, "ann@example.com", shop.realm_id)
    await login(idp, "ann@example.com", client_id=shop.client_id)  # a sign-in in Shop's pool
    await login(idp, "nobody@example.com", client_id=shop.client_id)  # and a failed one
    await bootstrap(idp)
    await login(idp, "root@example.com")  # QAuth's own
    async with idp.factory() as s:
        rows = (await s.execute(select(AuditLog))).scalars().all()
    by_pool: dict = {}
    for r in rows:
        by_pool.setdefault(r.realm_id, set()).add((r.event, r.actor_email))
    assert ("auth.sign_in", "ann@example.com") in by_pool[shop.realm_id]
    assert any(e == "auth.sign_in_failed" for e, _ in by_pool[shop.realm_id])
    assert all(email != "ann@example.com" for _, email in by_pool[INSTANCE_REALM_ID])
    assert ("auth.sign_in", "root@example.com") in by_pool[INSTANCE_REALM_ID]


async def audit_of(idp, path, token_):  # type: ignore[no-untyped-def]
    r = await idp.get(path, headers=bearer(token_))
    assert r.status_code == 200, (path, r.status_code, r.text)
    return r.json()["items"]


async def test_qauth_admins_do_not_see_an_apps_audit_but_the_pool_admin_does(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    root = await signed_in(idp)
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    base = f"/auth/admin/projects/{shop.client_id}"
    inv = await idp.post(
        f"{base}/first-admin",
        headers=bearer(root),
        json={"email": "boss@shop.example.com"},
    )
    await idp.post(
        "/auth/register",
        json={"token": inv.json()["token"], "email": "boss@shop.example.com", "password": PW},
    )
    boss = await signed_in(idp, "boss@shop.example.com", shop.client_id)
    await idp.post("/auth/step-up", headers=bearer(boss), json={"password": PW})
    theirs = await audit_of(idp, "/auth/admin/audit?limit=500", root)
    assert "boss@shop.example.com" not in str(theirs)  # QAuth's audit page: nothing about the pool
    assert "realm.first_admin_invited" in {r["event"] for r in theirs}  # but its own break-glass
    mine = await audit_of(idp, f"{base}/audit?limit=200", boss)
    assert "realm.first_admin_invited" in {r["event"] for r in mine}  # the app's log shows it too
    # the pool's administrator has no say over QAuth's own log
    assert (await idp.get("/auth/admin/audit", headers=bearer(boss))).status_code == 403


async def test_pool_admin_sees_the_pools_sign_ins_filters_and_exports(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    other = await app_in(idp, "Other")
    await person(idp, "ann@example.com", shop.realm_id)
    await person(idp, "zed@example.com", other.realm_id)
    root = await signed_in(idp)
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    inv = await idp.post(
        f"/auth/admin/projects/{shop.client_id}/first-admin",
        headers=bearer(root),
        json={"email": "boss@shop.example.com"},
    )
    await idp.post(
        "/auth/register",
        json={"token": inv.json()["token"], "email": "boss@shop.example.com", "password": PW},
    )
    await login(idp, "ann@example.com", client_id=shop.client_id)
    await login(idp, "nobody@example.com", client_id=shop.client_id)  # a failed sign-in
    await login(idp, "zed@example.com", client_id=other.client_id)  # another pool
    boss = await signed_in(idp, "boss@shop.example.com", shop.client_id)
    await idp.post("/auth/step-up", headers=bearer(boss), json={"password": PW})
    base = f"/auth/admin/projects/{shop.client_id}"
    everything = await audit_of(idp, f"{base}/audit?limit=200", boss)
    assert ("auth.sign_in", "ann@example.com") in {
        (r["event"], r["actor_email"]) for r in everything
    }
    assert "zed@example.com" not in str(everything)  # another pool's people stay out
    failed = await audit_of(idp, f"{base}/audit?outcome=failure&category=sign_ins", boss)
    assert failed and all(r["outcome"] == "failure" for r in failed)
    assert all(r["event"] in CATEGORIES["sign_ins"] for r in failed)
    roles = await audit_of(idp, f"{base}/audit?category=roles", boss)
    assert all(r["event"] in CATEGORIES["roles"] for r in roles)
    bad = await idp.get(f"{base}/audit?category=bogus", headers=bearer(boss))
    assert bad.status_code == 422
    csv = await idp.get(f"{base}/audit/export?category=sign_ins", headers=bearer(boss))
    assert (
        csv.status_code == 200
        and "ann@example.com" in csv.text
        and "zed@example.com" not in csv.text
    )
    private = await idp.get(f"{base}/audit/export", headers=bearer(root))
    assert private.status_code == 403 and private.json()["error"]["code"] == "pool_private"


async def test_reports_leave_an_apps_people_out(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    for n in range(3):
        await person(idp, f"p{n}@example.com", shop.realm_id)
        await login(idp, f"p{n}@example.com", client_id=shop.client_id)
    root = await signed_in(idp)
    r = await idp.get("/auth/admin/reports?days=7", headers=bearer(root))
    assert r.status_code == 200, r.text
    report = r.json()
    assert report["people"]["total"] == 1  # only QAuth's own person
    signed = (
        sum(day.get("ok", 0) for day in report["sign_ins"]["by_day"])
        if "by_day" in report["sign_ins"]
        else None
    )
    assert signed is None or signed == 1  # the three sign-ins in the app's pool are not counted
