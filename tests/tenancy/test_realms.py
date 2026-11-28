# SPDX-License-Identifier: Apache-2.0
"""User pools: the people of one app or group cannot be read, used or signed in from another."""

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, REDIRECT, app_in, authorize_params, group, location, person
from http_helpers import PW, Factory, bearer, bootstrap, build, login, make_user, signed_in
from qauth.errors import AuthError, Conflict
from qauth.models import AuditLog, OidcClient, Realm, User


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def opens(idp, client):  # type: ignore[no-untyped-def]
    r = await idp.get(
        "/auth/oidc/authorize", params=authorize_params(client.client_id, scope="openid email")
    )
    return location(r)


async def test_the_same_email_in_two_pools_is_two_people(idp) -> None:  # type: ignore[no-untyped-def]
    shop, docs = await app_in(idp, "Shop"), await app_in(idp, "Docs")  # a pool each
    a = await person(idp, "ann@example.com", shop.realm_id)
    b = await person(idp, "ann@example.com", docs.realm_id)
    c = await make_user(idp, "ann@example.com")  # QAuth's own pool
    assert len({a.id, b.id, c.id}) == 3
    async with idp.factory() as s:
        with pytest.raises(Conflict):  # but not twice in one pool
            await idp.q.accounts.create_user(
                s, email="ann@example.com", password=PW, realm_id=shop.realm_id
            )


async def test_signing_in_only_looks_in_one_pool(idp) -> None:  # type: ignore[no-untyped-def]
    shop, docs = await app_in(idp, "Shop"), await app_in(idp, "Docs")
    await person(idp, "ann@example.com", shop.realm_id)
    assert (await login(idp, "ann@example.com", client_id=shop.client_id)).status_code == 200
    idp.cookies.clear()
    for client_id in (docs.client_id, None, "c_nothing"):  # another app, QAuth itself, no such app
        r = await login(idp, "ann@example.com", client_id=client_id)
        assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_credentials"


async def test_an_app_never_signs_in_someone_from_another_pool(idp) -> None:  # type: ignore[no-untyped-def]
    shop, docs = await app_in(idp, "Shop"), await app_in(idp, "Docs")
    await person(idp, "ann@example.com", shop.realm_id)
    await login(idp, "ann@example.com", client_id=shop.client_id)
    assert "code" in (await opens(idp, shop))[1]
    url, query = await opens(idp, docs)  # signed in, but as one of Shop's people
    assert url.endswith("/login") and query["client_id"] == docs.client_id


async def test_apps_in_a_group_share_their_people(idp) -> None:  # type: ignore[no-untyped-def]
    realm = await group(idp)
    shop, docs = await app_in(idp, "Shop", realm), await app_in(idp, "Docs", realm)
    assert shop.realm_id == docs.realm_id == realm
    await person(idp, "ann@example.com", realm)
    await login(idp, "ann@example.com", client_id=shop.client_id)
    assert "code" in (await opens(idp, shop))[1]
    assert "code" in (await opens(idp, docs))[1]  # one login, both apps


async def test_only_people_of_the_pool_can_be_members(idp) -> None:  # type: ignore[no-untyped-def]
    shop, docs = await app_in(idp, "Shop"), await app_in(idp, "Docs")
    stranger = await person(idp, "ann@example.com", docs.realm_id)
    async with idp.factory() as s:
        with pytest.raises(AuthError) as err:
            await idp.q.projects.add_member(s, shop.client_id, stranger.id)
        assert err.value.status == 404


async def test_only_qauth_people_can_be_administrators(idp) -> None:  # type: ignore[no-untyped-def]
    shop = await app_in(idp, "Shop")
    async with idp.factory() as s:
        with pytest.raises(AuthError) as err:
            await idp.q.accounts.create_user(
                s, email="boss@example.com", password=PW, is_admin=True, realm_id=shop.realm_id
            )
        assert err.value.code == "admin_only_in_instance"


async def test_qauth_administrators_cannot_read_an_apps_people(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    ann = await person(idp, "ann@example.com", shop.realm_id)
    root = await signed_in(idp)
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    base = f"/auth/admin/projects/{shop.client_id}"
    for path in (f"{base}/members", f"{base}/invitations", f"{base}/audit", f"{base}/reports"):
        r = await idp.get(path, headers=bearer(root))
        assert r.status_code == 403 and r.json()["error"]["code"] == "pool_private", path
    # what they can still do: set the app up
    assert (await idp.get(base, headers=bearer(root))).status_code == 200
    # the user list and every action on a person are about QAuth's own people only
    listed = (await idp.get("/auth/admin/users", headers=bearer(root))).json()
    assert [u["email"] for u in listed["items"]] == ["root@example.com"]
    for verb, path in (
        ("get", f"/auth/admin/users/{ann.id}"),
        ("post", f"/auth/admin/users/{ann.id}/disable"),
        ("post", f"/auth/admin/users/{ann.id}/temporary-password"),
        ("get", f"/auth/admin/users/{ann.id}/export"),
        ("delete", f"/auth/admin/users/{ann.id}"),
    ):
        r = await getattr(idp, verb)(path, headers=bearer(root))
        assert r.status_code == 404, path
    async with idp.factory() as s:
        assert (await s.get(User, ann.id)).status == "active"


async def test_break_glass_starts_a_pool_and_resets_a_password_and_is_audited(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    root = await signed_in(idp)
    base = f"/auth/admin/projects/{shop.client_id}"
    body = {"email": "boss@shop.example.com"}
    assert (
        await idp.post(f"{base}/first-admin", headers=bearer(root), json=body)
    ).status_code == 403
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    inv = await idp.post(f"{base}/first-admin", headers=bearer(root), json=body)
    assert inv.status_code == 201 and inv.json()["token"]
    # the invited person joins the app's pool and then runs it
    r = await idp.post(
        "/auth/register",
        json={"token": inv.json()["token"], "email": "boss@shop.example.com", "password": PW},
    )
    assert r.status_code == 201, r.text
    boss = await signed_in(idp, "boss@shop.example.com", shop.client_id)
    await idp.post("/auth/step-up", headers=bearer(boss), json={"password": PW})
    members = await idp.get(f"{base}/members", headers=bearer(boss))
    assert [m["email"] for m in members.json()] == ["boss@shop.example.com"]
    # a lost password: QAuth's administrator resets it without seeing anyone
    miss = await idp.post(
        f"{base}/reset-password", headers=bearer(root), json={"email": "no@x.com"}
    )
    # SEC-434: an unknown address is answered like a known non-administrator
    assert miss.status_code == 409 and miss.json()["error"]["code"] == "pool_has_administrator"
    reset = await idp.post(
        f"{base}/reset-password", headers=bearer(root), json={"email": "boss@shop.example.com"}
    )
    assert reset.status_code == 200 and reset.json()["temporary_password"]
    async with idp.factory() as s:
        events = set((await s.execute(select(AuditLog.event))).scalars())
    assert {"realm.first_admin_invited", "realm.password_reset"} <= events


async def test_break_glass_refuses_a_pool_that_already_has_an_administrator(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-142: no second first-admin, and no password reset for anyone but a pool administrator."""
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    root = await signed_in(idp)
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    base = f"/auth/admin/projects/{shop.client_id}"
    bob = await person(idp, "bob@shop.example.com", shop.realm_id)
    first = await idp.post(
        f"{base}/first-admin", headers=bearer(root), json={"email": "boss@shop.example.com"}
    )
    assert first.status_code == 201
    r = await idp.post(
        "/auth/register",
        json={"token": first.json()["token"], "email": "boss@shop.example.com", "password": PW},
    )
    assert r.status_code == 201
    again = await idp.post(
        f"{base}/first-admin", headers=bearer(root), json={"email": "two@shop.example.com"}
    )
    assert again.status_code == 409 and again.json()["error"]["code"] == "pool_has_administrator"
    other = await idp.post(
        f"{base}/reset-password", headers=bearer(root), json={"email": bob.email}
    )
    assert other.status_code == 409
    ghost = await idp.post(
        f"{base}/reset-password", headers=bearer(root), json={"email": "ghost@shop.example.com"}
    )
    assert ghost.status_code == 409 and ghost.json() == other.json()  # SEC-434
    boss = await idp.post(
        f"{base}/reset-password", headers=bearer(root), json={"email": "boss@shop.example.com"}
    )
    assert boss.status_code == 200


async def test_an_app_moves_only_while_its_pool_is_empty(idp) -> None:  # type: ignore[no-untyped-def]
    shop = await app_in(idp, "Shop")
    realm = await group(idp)
    async with idp.factory() as s:
        before = shop.realm_id
        moved = await idp.q.realms.move_client(s, shop.client_id, realm)
        assert moved.realm_id == realm
        assert await s.get(Realm, before) is None  # its own empty pool is gone
    await person(idp, "ann@example.com", realm)
    async with idp.factory() as s:
        for target in (None, await group(idp, "Other")):
            with pytest.raises(Conflict) as err:
                await idp.q.realms.move_client(s, shop.client_id, target)
            assert err.value.code == "realm_has_users"
    # a group with people cannot be deleted, and neither can one that still has apps
    async with idp.factory() as s:
        with pytest.raises(Conflict):
            await idp.q.realms.delete_group(s, realm)
    full = await group(idp, "Busy")
    await app_in(idp, "Busy app", full)
    async with idp.factory() as s:
        with pytest.raises(Conflict) as err:
            await idp.q.realms.delete_group(s, full)
        assert err.value.code == "realm_has_apps"
    empty = await group(idp, "Empty")
    async with idp.factory() as s:
        await idp.q.realms.delete_group(s, empty)
        assert await s.get(Realm, empty) is None


async def test_leaving_a_group_when_empty_gives_the_app_its_own_pool(idp) -> None:  # type: ignore[no-untyped-def]
    realm = await group(idp)
    shop = await app_in(idp, "Shop", realm)
    async with idp.factory() as s:
        moved = await idp.q.realms.move_client(s, shop.client_id, None)
        own = await s.get(Realm, moved.realm_id)
        assert own is not None and own.kind == "standalone" and moved.realm_id != realm
        await idp.q.realms.delete_group(s, realm)  # the app left, so the group is empty
        assert await s.get(Realm, realm) is None


async def test_deleting_an_app_takes_its_own_pool_and_people_with_it(idp) -> None:  # type: ignore[no-untyped-def]
    own, shared = await app_in(idp, "Own"), await group(idp)
    kept = await app_in(idp, "Kept", shared)
    gone_user = await person(idp, "ann@example.com", own.realm_id)
    keep_user = await person(idp, "bob@example.com", shared)
    async with idp.factory() as s:
        await idp.q.oidc.delete_client(s, own.client_id)
        assert await s.get(User, gone_user.id) is None and await s.get(Realm, own.realm_id) is None
        await idp.q.oidc.delete_client(s, kept.client_id)  # a group stays, with its people
        assert (
            await s.get(User, keep_user.id) is not None and await s.get(Realm, shared) is not None
        )


async def test_deleting_an_app_pool_removes_what_hung_off_it(idp) -> None:  # type: ignore[no-untyped-def]
    """DB-031, DB-032, DB-321: directory keys, providers, signing keys and pool settings go too,
    and a stale directory key of a gone pool no longer authenticates."""
    from qauth.federation.scim import ScimError
    from qauth.models import InstanceSetting, ScimToken, SigningKey, SsoProvider
    from qauth.tokens import hash_token

    own, shared = await app_in(idp, "Own"), await group(idp)
    await idp.get(f"/auth/jwks/{own.realm_id}")  # makes the pool's first signing key
    async with idp.factory() as s:
        s.add(
            ScimToken(
                realm_id=own.realm_id,
                name="dir",
                token_hash=hash_token("qs_x"),
                created_at=idp.q.clock(),
            )
        )
        s.add(
            SsoProvider(
                realm_id=own.realm_id,
                slug="okta-own",
                label="Okta",
                issuer="https://i.example",
                client_id="c",
                client_secret_enc="x",
                created_at=idp.q.clock(),
            )
        )
        s.add(InstanceSetting(key=f"signup:{own.realm_id}", value={"mode": "closed"}))
        s.add(InstanceSetting(key=f"signup:{shared}", value={"mode": "closed"}))
        await s.commit()
        assert (
            await s.execute(select(SigningKey).where(SigningKey.realm_id == own.realm_id))
        ).first()
        await idp.q.oidc.delete_client(s, own.client_id)
        for model in (ScimToken, SsoProvider, SigningKey):
            assert (
                await s.execute(select(model).where(model.realm_id == own.realm_id))
            ).first() is None
        assert await s.get(InstanceSetting, f"signup:{own.realm_id}") is None
        assert await s.get(InstanceSetting, f"signup:{shared}") is not None  # another pool's stays
    # a key left behind by an older version stops working with its pool
    async with idp.factory() as s:
        s.add(
            ScimToken(
                realm_id=own.realm_id,
                name="old",
                token_hash=hash_token("qs_old"),
                created_at=idp.q.clock(),
            )
        )
        await s.commit()
        with pytest.raises(ScimError):
            await idp.q.scim.authenticate(s, "qs_old")


# ---- the admin API for pools ----


async def test_groups_are_managed_over_http_and_show_head_counts_only(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    root = await signed_in(idp)
    assert (await idp.get("/auth/admin/realms", headers=bearer(root))).json() == []
    assert (
        await idp.post("/auth/admin/realms", headers=bearer(root), json={"name": "Suite"})
    ).status_code == 403
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    made = await idp.post("/auth/admin/realms", headers=bearer(root), json={"name": "Suite"})
    assert made.status_code == 201 and made.json()["kind"] == "group" and made.json()["users"] == 0
    gid = made.json()["id"]
    body = {"name": "Shop", "redirect_uris": [REDIRECT], "realm_id": gid}
    shop = await idp.post("/auth/admin/oidc-clients", headers=bearer(root), json=body)
    assert shop.status_code == 201 and shop.json()["realm_id"] == gid
    alone = await idp.post(
        "/auth/admin/oidc-clients",
        headers=bearer(root),
        json={**body, "name": "Docs", "realm_id": None},
    )
    assert alone.json()["realm_id"] != gid  # its own pool
    await person(idp, "ann@example.com", uuid_of(gid))
    listed = {
        r["name"]: r for r in (await idp.get("/auth/admin/realms", headers=bearer(root))).json()
    }
    assert listed["Suite"]["users"] == 1 and [a["name"] for a in listed["Suite"]["apps"]] == [
        "Shop"
    ]
    assert "ann@example.com" not in (await idp.get("/auth/admin/realms", headers=bearer(root))).text
    renamed = await idp.patch(
        f"/auth/admin/realms/{gid}", headers=bearer(root), json={"name": "Company"}
    )
    assert renamed.json()["name"] == "Company"
    busy = await idp.delete(f"/auth/admin/realms/{gid}", headers=bearer(root))
    assert busy.status_code == 409
    # a person who is not an instance administrator sees none of this
    await make_user(idp, "plain@example.com", must_change_password=False)
    plain = await signed_in(idp, "plain@example.com")
    assert (await idp.get("/auth/admin/realms", headers=bearer(plain))).status_code == 403


def uuid_of(text):  # type: ignore[no-untyped-def]
    import uuid

    return uuid.UUID(text)


async def test_an_app_is_moved_over_http_only_while_empty(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    root = await signed_in(idp)
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    gid = (
        await idp.post("/auth/admin/realms", headers=bearer(root), json={"name": "Suite"})
    ).json()["id"]
    shop = await app_in(idp, "Shop")
    base = f"/auth/admin/projects/{shop.client_id}"
    view = (await idp.get(base, headers=bearer(root))).json()
    assert view["realm"]["kind"] == "standalone" and view["realm"]["users"] == 0
    moved = await idp.put(f"{base}/realm", headers=bearer(root), json={"realm_id": gid})
    assert moved.status_code == 200 and moved.json()["realm"]["id"] == gid
    await person(idp, "ann@example.com", uuid_of(gid))
    refused = await idp.put(f"{base}/realm", headers=bearer(root), json={"realm_id": None})
    assert refused.status_code == 409 and refused.json()["error"]["code"] == "realm_has_users"


async def test_an_invited_person_is_told_which_app_to_sign_in_to(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    root = await signed_in(idp)
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    inv = await idp.post(
        f"/auth/admin/projects/{shop.client_id}/first-admin",
        headers=bearer(root),
        json={"email": "boss@shop.example.com"},
    )
    r = await idp.post(
        "/auth/register",
        json={"token": inv.json()["token"], "email": "boss@shop.example.com", "password": PW},
    )
    assert r.status_code == 201 and r.json()["client_id"] == shop.client_id
    # an ordinary invitation to QAuth itself names no app
    async with idp.factory() as s:
        _, token = await idp.q.invitations.create(s, role="viewer")
    plain = await idp.post(
        "/auth/register", json={"token": token, "email": "p@example.com", "password": PW}
    )
    assert plain.json()["client_id"] is None


async def test_an_app_sign_in_page_offers_no_providers_and_names_the_app(idp) -> None:  # type: ignore[no-untyped-def]
    shop = await app_in(idp, "Shop")
    body = (await idp.get("/auth/config", params={"client_id": shop.client_id})).json()
    assert body["project"] == "Shop" and body["sso_providers"] == [] and body["setup"] is False


async def test_an_app_in_a_group_can_ask_for_more_than_its_group_but_never_less(idp) -> None:  # type: ignore[no-untyped-def]
    realm = await group(idp)
    qbase, qfin = (
        await app_in(idp, "QBase", realm),
        await app_in(idp, "QFin", realm),
    )  # access "everyone"
    solo = await app_in(idp, "Solo")  # an app with its own people
    q = idp.q
    async with idp.factory() as s:

        async def fresh(c):  # type: ignore[no-untyped-def]
            return await q.oidc._client(s, c.client_id)

        views = {c.client_id: await q.projects.view(s, c.client_id) for c in (qbase, qfin)}
        assert views[qfin.client_id]["extra"] == {"mfa": False, "members_only": False}
        assert not await q.projects.mfa_required(
            s, await fresh(qfin)
        ) and not await q.projects.members_only(s, await fresh(qfin))
        # QFin asks for two-step and for members only, for itself
        view = await q.projects.update(s, qfin.client_id, extra_mfa=True, extra_members_only=True)
        assert view["extra"] == {"mfa": True, "members_only": True}
        assert view["mfa_required"] is True and view["group_asks_mfa"] is False
        assert (
            view["access"] == "everyone" and view["mfa"] == "off"
        )  # the group's own choice is untouched
        # QBase, in the same group, is unaffected
        assert not await q.projects.mfa_required(s, await fresh(qbase))
        assert not await q.projects.members_only(s, await fresh(qbase))
        base = await q.projects.view(s, qbase.client_id)
        assert (
            base["extra"] == {"mfa": False, "members_only": False} and base["access"] == "everyone"
        )
        # the group then asks for the same: effective is "either asks", and the app's own stays on record
        await q.projects.update(s, qbase.client_id, mfa="required", access="members")
        again = await q.projects.view(s, qfin.client_id)
        assert again["group_asks_mfa"] is True and again["group_asks_members_only"] is True
        assert again["mfa_required"] and again["extra"]["mfa"] is True
        # the group turns it off again: QFin still asks, QBase no longer does
        await q.projects.update(s, qbase.client_id, mfa="off", access="everyone")
        assert await q.projects.mfa_required(
            s, await fresh(qfin)
        ) and not await q.projects.mfa_required(s, await fresh(qbase))
        assert await q.projects.members_only(
            s, await fresh(qfin)
        ) and not await q.projects.members_only(s, await fresh(qbase))
        # an app with its own people has its own choices: the extras are not for it
        with pytest.raises(AuthError):
            await q.projects.update(s, solo.client_id, extra_mfa=True)
        assert (await q.projects.view(s, solo.client_id))["extra"] == {
            "mfa": False,
            "members_only": False,
        }
        # and lowering is not possible: switching the extra off leaves the group's choice alone
        await q.projects.update(s, qbase.client_id, mfa="required")
        await q.projects.update(s, qfin.client_id, extra_mfa=False)
        assert await q.projects.mfa_required(s, await fresh(qfin))  # the group still asks


async def test_members_only_for_one_app_of_a_group_keeps_a_non_member_out_of_that_app_only(
    idp,
) -> None:  # type: ignore[no-untyped-def]
    realm = await group(idp)
    qbase, qfin = await app_in(idp, "QBase", realm), await app_in(idp, "QFin", realm)
    ann = await person(idp, "ann@example.com", realm)
    async with idp.factory() as s:
        await idp.q.projects.update(s, qfin.client_id, extra_members_only=True)
        await idp.q.projects.add_member(s, qbase.client_id, ann.id)
    await idp.post(
        "/auth/login",
        json={"email": "ann@example.com", "password": PW, "client_id": qbase.client_id},
    )
    assert "code" in (await opens(idp, qbase))[1]
    assert (await opens(idp, qfin))[1].get("error_description") == "not_a_member"
    async with idp.factory() as s:
        listed = await idp.q.projects.projects_of(s, ann.id)
    assert [p["name"] for p in listed] == ["QBase"]  # QFin is not offered to her either
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, qfin.client_id, ann.id)
    assert "code" in (await opens(idp, qfin))[1]


async def test_the_extras_are_set_by_the_app_administrators_over_http(idp) -> None:  # type: ignore[no-untyped-def]
    from flows import pool_boss

    await bootstrap(idp)
    realm = await group(idp)
    qfin = await app_in(idp, "QFin", realm)
    _, boss = await pool_boss(idp, qfin)
    r = await idp.patch(
        f"/auth/admin/projects/{qfin.client_id}",
        headers=bearer(boss),
        json={"extra_mfa": True},
    )
    assert (
        r.status_code == 200
        and r.json()["extra"]["mfa"] is True
        and r.json()["mfa_required"] is True
    )


async def test_a_big_pool_is_erased_by_housekeeping_in_batches(idp, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """SRV-119: past the inline limit the request only queues the erasure."""
    from qauth.federation import oidc_provider_clients
    from qauth.models import InstanceSetting

    monkeypatch.setattr(oidc_provider_clients, "INLINE_ERASE_LIMIT", 1)
    own = await app_in(idp, "Own")
    users = [await person(idp, f"u{i}@example.com", own.realm_id) for i in range(3)]
    async with idp.factory() as s:
        await idp.q.oidc.delete_client(s, own.client_id)
        assert await s.get(User, users[0].id) is not None  # not erased inside the request
        assert await s.get(InstanceSetting, f"pool-erase:{own.realm_id}") is not None
        assert await idp.q.oidc.erase_queued_pools(s, batch=2) == 2
        assert await s.get(Realm, own.realm_id) is not None  # one person left
        assert await idp.q.oidc.erase_queued_pools(s, batch=2) == 1
        assert await s.get(Realm, own.realm_id) is None
        assert await s.get(InstanceSetting, f"pool-erase:{own.realm_id}") is None
        assert await idp.q.oidc.erase_queued_pools(s) == 0


async def test_moving_an_app_between_pools_over_http_is_for_instance_admins(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    root = await signed_in(idp)
    shop = await app_in(idp, "Shop")
    realm = await group(idp)
    path = f"/auth/admin/projects/{shop.client_id}/realm"
    # a settings manager who is not an instance admin is refused
    idp.q.registry.set_role("settings", ["qauth.settings.manage"])
    staff = await make_user(idp, "staff@example.com", must_change_password=False)
    async with idp.factory() as s:
        await idp.q.rbac.assign(s, staff.id, "settings")
    desk = await signed_in(idp, "staff@example.com")
    await idp.post("/auth/step-up", headers=bearer(desk), json={"password": PW})
    r = await idp.put(path, headers=bearer(desk), json={"realm_id": str(realm)})
    assert r.status_code == 403 and r.json()["error"]["code"] == "instance_admin_required"
    # an instance admin needs a fresh step-up, then it works
    r = await idp.put(path, headers=bearer(root), json={"realm_id": str(realm)})
    assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    r = await idp.put(path, headers=bearer(root), json={"realm_id": str(realm)})
    assert r.status_code == 200, r.text
    async with idp.factory() as s:
        row = await s.scalar(select(OidcClient).where(OidcClient.client_id == shop.client_id))
        assert row is not None and row.realm_id == realm


async def test_oidc_clients_and_instance_email_are_for_instance_admins(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-167, SEC-330: holding settings.manage is not enough to rewrite redirect URIs or the mailer."""
    await bootstrap(idp)
    await signed_in(idp)
    shop = await app_in(idp, "Shop")
    idp.q.registry.set_role("settings", ["qauth.settings.manage"])
    staff = await make_user(idp, "staff@example.com", must_change_password=False)
    async with idp.factory() as s:
        await idp.q.rbac.assign(s, staff.id, "settings")
    desk = await signed_in(idp, "staff@example.com")
    await idp.post("/auth/step-up", headers=bearer(desk), json={"password": PW})
    smtp = {
        "host": "mail.example.com",
        "port": 587,
        "sender": "a@example.com",
        "security": "starttls",
    }
    calls = (
        idp.post(
            "/auth/admin/oidc-clients",
            headers=bearer(desk),
            json={"name": "X", "redirect_uris": ["https://x.example.com/cb"]},
        ),
        idp.patch(
            f"/auth/admin/oidc-clients/{shop.client_id}", headers=bearer(desk), json={"name": "Y"}
        ),
        idp.delete(f"/auth/admin/oidc-clients/{shop.client_id}", headers=bearer(desk)),
        idp.put("/auth/admin/email", headers=bearer(desk), json=smtp),
        idp.delete("/auth/admin/email", headers=bearer(desk)),
        # SEC-433: the audit webhook receives (and can replay) the whole audit history
        idp.put(
            "/auth/admin/audit-webhook",
            headers=bearer(desk),
            json={"url": "https://8.8.8.8/a", "secret": "s3cret-value"},
        ),
        idp.post("/auth/admin/audit-webhook/test", headers=bearer(desk)),
        idp.delete("/auth/admin/audit-webhook", headers=bearer(desk)),
    )
    for call in calls:
        r = await call
        assert r.status_code == 403 and r.json()["error"]["code"] == "instance_admin_required"
