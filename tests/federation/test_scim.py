# SPDX-License-Identifier: Apache-2.0
"""SCIM 2.0 provisioning: a directory keeps one pool of people in step."""

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, project_admin, register
from http_helpers import PW, Factory, bearer, bootstrap, build, make_user, signed_in
from qauth.models import INSTANCE_REALM_ID, AuditLog, User

BASE = "/auth/scim/v2"
USER = "urn:ietf:params:scim:schemas:core:2.0:User"


@pytest.fixture
async def c(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST
    ) as client:
        client.q, client.factory = q, session_factory  # type: ignore[attr-defined]
        yield client


async def key(c, root) -> str:  # type: ignore[no-untyped-def]
    await c.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    r = await c.post("/auth/admin/scim-tokens", headers=bearer(root), json={"name": "Entra"})
    assert r.status_code == 201, r.text
    assert r.json()["base_url"] == f"{ISSUER_HOST}{BASE}"
    return r.json()["token"]


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_nothing_works_without_a_valid_key(c) -> None:  # type: ignore[no-untyped-def]
    for headers in ({}, auth("qs_nope"), auth("nope")):
        r = await c.get(f"{BASE}/Users", headers=headers)
        assert r.status_code == 401
        assert r.headers["content-type"].startswith("application/scim+json")
        assert r.json()["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]
    # a session or an API token of an administrator is not a directory key
    await bootstrap(c)
    root = await signed_in(c)
    assert (await c.get(f"{BASE}/Users", headers=bearer(root))).status_code == 401


async def test_a_directory_creates_finds_changes_disables_and_removes_people(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    root = await signed_in(c)
    token = await key(c, root)
    h = auth(token)
    assert (await c.get(f"{BASE}/ServiceProviderConfig", headers=h)).json()["patch"][
        "supported"
    ] is True

    made = await c.post(
        f"{BASE}/Users",
        headers=h,
        json={
            "schemas": [USER],
            "userName": "Ann@Example.com",
            "name": {"givenName": "Ann", "familyName": "Lee"},
            "active": True,
        },
    )
    assert made.status_code == 201, made.text
    ann = made.json()
    assert (
        ann["userName"] == "ann@example.com"
        and ann["displayName"] == "Ann Lee"
        and ann["active"] is True
    )
    assert made.headers["location"] == ann["meta"]["location"]
    assert (
        await c.post(f"{BASE}/Users", headers=h, json={"userName": "ann@example.com"})
    ).status_code == 409
    assert (
        await c.post(f"{BASE}/Users", headers=h, json={"userName": "not-an-address"})
    ).status_code == 400

    found = await c.get(
        f"{BASE}/Users", headers=h, params={"filter": 'userName eq "ANN@example.com"'}
    )
    assert found.json()["totalResults"] == 1 and found.json()["Resources"][0]["id"] == ann["id"]
    assert (
        await c.get(f"{BASE}/Users", headers=h, params={"filter": 'name.givenName co "A"'})
    ).status_code == 400
    page = await c.get(f"{BASE}/Users", headers=h, params={"count": 1, "startIndex": 1})
    assert (
        page.json()["itemsPerPage"] == 1 and page.json()["totalResults"] >= 2
    )  # Ann and the administrator

    # a directory turns them off (the way Entra and Okta do), and back on
    off = await c.patch(
        f"{BASE}/Users/{ann['id']}",
        headers=h,
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "Replace", "path": "active", "value": "False"}],
        },
    )
    assert off.status_code == 200 and off.json()["active"] is False
    async with c.factory() as s:
        assert (await s.get(User, __import__("uuid").UUID(ann["id"]))).status == "disabled"
    sign_in = await c.post("/auth/login", json={"email": "ann@example.com", "password": PW})
    assert sign_in.status_code == 401 and sign_in.json()["error"]["code"] == "invalid_credentials"
    on = await c.patch(
        f"{BASE}/Users/{ann['id']}",
        headers=h,
        json={
            "Operations": [{"op": "replace", "value": {"active": True, "displayName": "Ann L."}}]
        },
    )
    assert on.json()["active"] is True and on.json()["displayName"] == "Ann L."
    renamed = await c.put(
        f"{BASE}/Users/{ann['id']}",
        headers=h,
        json={"userName": "ann@example.com", "displayName": "Ann Lee", "active": True},
    )
    assert renamed.json()["displayName"] == "Ann Lee"
    assert (
        await c.put(f"{BASE}/Users/{ann['id']}", headers=h, json={"userName": "other@example.com"})
    ).json()["scimType"] == "mutability"

    assert (await c.delete(f"{BASE}/Users/{ann['id']}", headers=h)).status_code == 204
    assert (await c.get(f"{BASE}/Users/{ann['id']}", headers=h)).status_code == 404
    assert (await c.get(f"{BASE}/Users/not-a-uuid", headers=h)).status_code == 404

    async with c.factory() as s:
        events = {r.event for r in (await s.execute(select(AuditLog))).scalars()}
    assert {
        "scim.token_created",
        "user.created_by_admin",
        "user.disabled",
        "user.enabled",
        "user.deleted",
    } <= events


async def test_qauths_own_administrators_cannot_be_changed_by_a_directory(c) -> None:  # type: ignore[no-untyped-def]
    boot = await bootstrap(c)
    root = await signed_in(c)
    h = auth(await key(c, root))
    admin_id = str(
        (
            await c.get(
                f"{BASE}/Users", headers=h, params={"filter": 'userName eq "root@example.com"'}
            )
        ).json()["Resources"][0]["id"]
    )
    assert boot  # the administrator exists
    for call in (
        c.patch(
            f"{BASE}/Users/{admin_id}",
            headers=h,
            json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
        ),
        c.delete(f"{BASE}/Users/{admin_id}", headers=h),
        c.put(
            f"{BASE}/Users/{admin_id}",
            headers=h,
            json={"userName": "root@example.com", "active": False},
        ),
    ):
        assert (await call).status_code == 403
    # and a directory can never make one
    made = await c.post(
        f"{BASE}/Users",
        headers=h,
        json={"userName": "x@example.com", "roles": [{"value": "admin"}], "is_admin": True},
    )
    async with c.factory() as s:
        assert (
            await s.execute(select(User.is_admin).where(User.email == "x@example.com"))
        ).scalar_one() is False
    assert made.status_code == 201


async def test_a_key_reaches_only_its_own_pool_and_can_be_revoked(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    root = await signed_in(c)
    await make_user(c, "staff@example.com")
    instance_key = await key(c, root)
    client, _ = await register(c)
    _, admin = await project_admin(c, client)
    await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    path = f"/auth/admin/projects/{client.client_id}/scim-tokens"
    # QAuth's administrators do not hold an app pool's directory key
    assert (await c.post(path, headers=bearer(root), json={"name": "x"})).status_code == 403
    made = await c.post(path, headers=bearer(admin), json={"name": "Okta"})
    assert made.status_code == 201, made.text
    pool_key = made.json()["token"]
    mine = await c.post(
        f"{BASE}/Users", headers=auth(pool_key), json={"userName": "staff@example.com"}
    )
    assert mine.status_code == 201  # the same address is a different person in another pool
    listed = await c.get(f"{BASE}/Users", headers=auth(pool_key))
    assert "root@example.com" not in {u["userName"] for u in listed.json()["Resources"]}
    theirs = (
        await c.get(
            f"{BASE}/Users",
            headers=auth(instance_key),
            params={"filter": 'userName eq "staff@example.com"'},
        )
    ).json()["Resources"][0]
    assert (
        await c.get(f"{BASE}/Users/{theirs['id']}", headers=auth(pool_key))
    ).status_code == 404  # not this pool's
    # TEST-303: the write verbs are just as blind to another pool's person
    other = f"{BASE}/Users/{theirs['id']}"
    for call in (
        c.patch(
            other,
            headers=auth(pool_key),
            json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
        ),
        c.put(
            other, headers=auth(pool_key), json={"userName": "staff@example.com", "active": False}
        ),
        c.delete(other, headers=auth(pool_key)),
    ):
        assert (await call).status_code == 404
    async with c.factory() as s:
        still = (
            await s.execute(
                select(User.status).where(
                    User.email == "staff@example.com", User.realm_id == INSTANCE_REALM_ID
                )
            )
        ).scalar_one()
    assert still == "active"
    # revoked keys stop working at once
    key_id = made.json()["id"]
    assert (await c.delete(f"{path}/{key_id}", headers=bearer(admin))).status_code == 204
    assert (await c.get(f"{BASE}/Users", headers=auth(pool_key))).status_code == 401
    assert (await c.get(f"{BASE}/Users", headers=auth(instance_key))).status_code == 200
    assert (await c.get(path, headers=bearer(admin))).json() == []


async def test_a_pool_holds_a_few_keys_and_wrong_guesses_are_throttled(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    root = await signed_in(c)
    await c.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    made = []
    for i in range(5):
        r = await c.post("/auth/admin/scim-tokens", headers=bearer(root), json={"name": f"k{i}"})
        assert r.status_code == 201
        made.append(r.json()["token"])
    assert (
        await c.post("/auth/admin/scim-tokens", headers=bearer(root), json={"name": "k6"})
    ).status_code == 422
    codes = {
        (await c.get(f"{BASE}/Users", headers=auth("qs_wrong"))).status_code for _ in range(30)
    }
    assert 429 in codes
    # SEC-435: the lock is for guesses; a valid key still gets through from the locked address
    good = made[0]
    assert (await c.get(f"{BASE}/Users", headers=auth(good))).status_code == 200
    assert (await c.get(f"{BASE}/Users", headers=auth("qs_wrong"))).status_code == 429


async def test_patching_one_name_part_keeps_the_other_and_odd_shapes_are_400(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    root = await signed_in(c)
    h = auth(await key(c, root))
    made = await c.post(
        f"{BASE}/Users",
        headers=h,
        json={"userName": "ann@example.com", "name": {"givenName": "Ann", "familyName": "Lee"}},
    )
    uid = made.json()["id"]
    r = await c.patch(
        f"{BASE}/Users/{uid}",
        headers=h,
        json={"Operations": [{"op": "replace", "path": "name.familyName", "value": "Poe"}]},
    )
    assert r.json()["displayName"] == "Ann Poe"
    # a pathless "name" that is not an object, then a name part: must not be a 500
    r = await c.patch(
        f"{BASE}/Users/{uid}",
        headers=h,
        json={
            "Operations": [
                {"op": "replace", "value": {"name": "Ann"}},
                {"op": "replace", "path": "name.givenName", "value": "Zed"},
            ]
        },
    )
    assert r.status_code < 500


async def test_a_directory_cannot_switch_on_an_account_an_administrator_disabled(c) -> None:  # type: ignore[no-untyped-def]
    """SEC-173: the directory only undoes its own disable."""
    import uuid

    await bootstrap(c)
    root = await signed_in(c)
    h = auth(await key(c, root))
    made = (
        await c.post(
            f"{BASE}/Users", headers=h, json={"schemas": [USER], "userName": "ann@example.com"}
        )
    ).json()
    ann = uuid.UUID(made["id"])
    # the directory's own disable can be undone by the directory
    patch = {"Operations": [{"op": "replace", "path": "active", "value": False}]}
    assert (await c.patch(f"{BASE}/Users/{made['id']}", headers=h, json=patch)).json()[
        "active"
    ] is False
    patch["Operations"][0]["value"] = True
    assert (await c.patch(f"{BASE}/Users/{made['id']}", headers=h, json=patch)).json()[
        "active"
    ] is True
    # an administrator's disable is not: neither PATCH nor PUT (absent active means on) switch it on
    async with c.factory() as s:
        await c.q.accounts.disable_user(s, ann)
    assert (await c.patch(f"{BASE}/Users/{made['id']}", headers=h, json=patch)).json()[
        "active"
    ] is False
    put = {"userName": "ann@example.com", "displayName": "Ann"}
    assert (await c.put(f"{BASE}/Users/{made['id']}", headers=h, json=put)).json()[
        "active"
    ] is False
    async with c.factory() as s:
        assert (await s.get(User, ann)).status == "disabled"
        await c.q.accounts.enable_user(s, ann)  # an administrator can
        assert (await s.get(User, ann)).status == "active"


async def test_bad_paging_values_answer_in_the_scim_error_shape_and_big_counts_are_clamped(
    c,
) -> None:  # type: ignore[no-untyped-def]
    """API-006."""
    await bootstrap(c)
    root = await signed_in(c)
    h = auth(await key(c, root))
    bad = await c.get(f"{BASE}/Users?count=abc", headers=h)
    assert bad.status_code == 400 and bad.json()["schemas"] == [
        "urn:ietf:params:scim:api:messages:2.0:Error"
    ]
    assert bad.json()["scimType"] == "invalidValue"
    assert bad.headers["content-type"].startswith("application/scim+json")
    ok = await c.get(f"{BASE}/Users?count=100000&startIndex=-5", headers=h)
    assert ok.status_code == 200 and ok.json()["startIndex"] == 1


async def test_a_person_created_inactive_is_never_active_even_briefly(c) -> None:  # type: ignore[no-untyped-def]
    """SRV-089: one transaction, born disabled."""
    await bootstrap(c)
    root = await signed_in(c)
    token = await key(c, root)
    made = await c.post(
        f"{BASE}/Users",
        headers=auth(token),
        json={"schemas": [USER], "userName": "off@example.com", "active": False},
    )
    assert made.status_code == 201 and made.json()["active"] is False
    async with c.factory() as s:
        user = (await s.execute(select(User).where(User.email == "off@example.com"))).scalar_one()
        events = (
            (await s.execute(select(AuditLog.event).where(AuditLog.target_id == str(user.id))))
            .scalars()
            .all()
        )
    assert user.status == "disabled"
    assert len(events) >= 2


async def test_a_directory_can_read_what_the_server_supports(c) -> None:  # type: ignore[no-untyped-def]
    assert (await c.get(f"{BASE}/Schemas")).status_code == 401
    assert (await c.get(f"{BASE}/ResourceTypes")).status_code == 401
    await bootstrap(c)
    h = auth(await key(c, await signed_in(c)))
    schemas = await c.get(f"{BASE}/Schemas", headers=h)
    assert schemas.status_code == 200 and schemas.headers["content-type"].startswith(
        "application/scim+json"
    )
    assert [r["id"] for r in schemas.json()["Resources"]] == [USER]
    types = await c.get(f"{BASE}/ResourceTypes", headers=h)
    assert types.status_code == 200
    only = types.json()["Resources"]
    assert [r["name"] for r in only] == ["User"] and only[0]["endpoint"] == "/Users"


async def test_a_directory_cannot_change_a_person_who_holds_a_role(c) -> None:  # type: ignore[no-untyped-def]
    """SEC-172: not only is_admin: a role holder is protected too."""
    await bootstrap(c)
    root = await signed_in(c)
    h = auth(await key(c, root))
    made = await c.post(
        f"{BASE}/Users", headers=h, json={"schemas": [USER], "userName": "lead@example.com"}
    )
    uid = made.json()["id"]
    async with c.factory() as s:
        import uuid as _uuid

        await c.q.rbac.assign(s, _uuid.UUID(uid), "admin")
    gone = await c.delete(f"{BASE}/Users/{uid}", headers=h)
    assert gone.status_code == 403
