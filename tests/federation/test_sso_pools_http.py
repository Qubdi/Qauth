# SPDX-License-Identifier: Apache-2.0
"""The pool's own administrators connect an identity provider for their app; QAuth's cannot."""

import httpx
import pytest

from fake_idp import FakeIdp
from flows import ISSUER_HOST, app_in, group, pool_boss
from http_helpers import Factory, bearer, bootstrap, build
from qauth.errors import AuthError


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


BODY = {
    "slug": "shop-login",
    "label": "Shop login",
    "issuer": FakeIdp.issuer,
    "client_id": "qauth-client",
    "client_secret": "idp-client-secret",
}


async def test_a_pool_admin_connects_a_provider_and_qauths_admins_cannot(idp) -> None:  # type: ignore[no-untyped-def]
    idp.q.config.allow_private_idp = True
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    root, boss = await pool_boss(idp, shop)
    base = f"/auth/admin/projects/{shop.client_id}/sso-providers"

    # QAuth's administrators may set the app up but never decide who may sign in as whom
    assert (await idp.get(base, headers=bearer(root))).status_code == 403
    assert (await idp.post(base, headers=bearer(root), json=BODY)).status_code == 403

    made = await idp.post(base, headers=bearer(boss), json=BODY)
    assert made.status_code == 201, made.text
    assert [p["slug"] for p in (await idp.get(base, headers=bearer(boss))).json()] == ["shop-login"]
    # it is the app's, not QAuth's
    assert (await idp.get("/auth/admin/sso-providers", headers=bearer(root))).json() == []
    assert (
        await idp.patch(
            "/auth/admin/sso-providers/shop-login", headers=bearer(root), json={"label": "x"}
        )
    ).status_code == 404
    # the app's sign-in page offers it
    page = (await idp.get("/auth/config", params={"client_id": shop.client_id})).json()
    assert [p["slug"] for p in page["sso_providers"]] == ["shop-login"]
    assert (await idp.get("/auth/config")).json()["sso_providers"] == []

    off = await idp.patch(f"{base}/shop-login", headers=bearer(boss), json={"enabled": False})
    assert off.status_code == 200 and off.json()["enabled"] is False
    assert (await idp.delete(f"{base}/shop-login", headers=bearer(boss))).status_code == 204


async def test_in_a_group_single_sign_on_is_the_groups_not_one_apps(idp) -> None:  # type: ignore[no-untyped-def]
    idp.q.config.allow_private_idp = True
    realm = await group(idp)
    one, two = await app_in(idp, "One", realm), await app_in(idp, "Two", realm)
    alone = await app_in(idp, "Alone")  # its own people
    async with idp.factory() as s:
        for slug in ("acme", "other"):
            await idp.q.sso.create_provider(
                s, **{**BODY, "slug": slug, "label": slug}, realm_id=realm
            )
        await idp.q.sso.create_provider(
            s, **{**BODY, "slug": "mine", "label": "mine"}, realm_id=alone.realm_id
        )

    async def shown(client):  # type: ignore[no-untyped-def]
        page = (await idp.get("/auth/config", params={"client_id": client.client_id})).json()
        return sorted(p["slug"] for p in page["sso_providers"])

    assert await shown(one) == await shown(two) == ["acme", "other"]  # the group's, for every app
    async with idp.factory() as s:
        for call in (
            {"sso_mode": "none"},
            {"sso_mode": "selected", "sso_providers": ["acme"]},
        ):
            with pytest.raises(AuthError) as err:
                await idp.q.projects.update(s, one.client_id, **call)  # not an app's own choice
            assert err.value.code == "invalid_project_policy"
        # an app with its own people still chooses for itself
        await idp.q.projects.update(s, alone.client_id, sso_mode="none")
    assert await shown(one) == ["acme", "other"] and await shown(alone) == []


async def test_the_sign_in_page_and_endpoint_for_an_sso_only_app(idp) -> None:  # type: ignore[no-untyped-def]
    idp.q.config.allow_private_idp = True
    await bootstrap(idp)
    shop = await app_in(idp, "Shop")
    root, boss = await pool_boss(idp, shop)
    base = f"/auth/admin/projects/{shop.client_id}"
    await idp.post(f"{base}/sso-providers", headers=bearer(boss), json=BODY)

    assert (await idp.get(f"{base}/password-login", headers=bearer(root))).status_code == 403
    state = (await idp.get(f"{base}/password-login", headers=bearer(boss))).json()
    assert state == {"enabled": True, "providers": 1}
    # the administrator has not yet signed in through the provider: not allowed to require it
    refused = await idp.put(f"{base}/password-login", headers=bearer(boss), json={"enabled": False})
    assert refused.status_code == 409 and refused.json()["error"]["code"] == "sso_not_verified"
    page = (await idp.get("/auth/config", params={"client_id": shop.client_id})).json()
    assert page["password_login"] is True and page["password_break_glass"] is False


async def test_group_wide_settings_need_the_administrator_of_every_app_in_the_group(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-171: the administrator of one app of a group cannot change what applies to its siblings."""
    from http_helpers import make_user, signed_in

    await bootstrap(idp)
    realm = await group(idp)
    one, two = await app_in(idp, "One", realm), await app_in(idp, "Two", realm)
    dana = await make_user(idp, "dana@example.com", realm_id=realm, must_change_password=False)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, one.client_id, dana.id, administrator=True)
    token = await signed_in(idp, "dana@example.com", one.client_id)
    await idp.post(
        "/auth/step-up", headers=bearer(token), json={"password": "Correct-horse-battery-9"}
    )
    base = f"/auth/admin/projects/{one.client_id}/sso-providers"
    refused = await idp.get(base, headers=bearer(token))
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "group_admin_required"
    # SEC-171 (rev 18): the group's policy, mailer and signing keys are group-wide too; what one
    # app adds for itself (its extras) stays its own administrator's
    root_url = f"/auth/admin/projects/{one.client_id}"
    smtp = {
        "host": "mail.example.com",
        "port": 587,
        "sender": "a@example.com",
        "security": "starttls",
    }
    group_wide = (
        ("patch", root_url, {"mfa": "required"}),
        ("patch", root_url, {"access": "everyone"}),
        ("put", f"{root_url}/email", smtp),
        ("post", f"{root_url}/email/test", {"to": "a@example.com"}),
        ("put", f"{root_url}/keys/schedule", {"rotate_every_days": 30}),
        ("post", f"{root_url}/keys/rotate", None),
    )
    for method, path, payload in group_wide:
        r = await getattr(idp, method)(
            path, headers=bearer(token), **({"json": payload} if payload is not None else {})
        )
        assert r.status_code == 403 and r.json()["error"]["code"] == "group_admin_required", path
    own = await idp.patch(root_url, headers=bearer(token), json={"extra_mfa": True})
    assert own.status_code == 200, own.text
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, two.client_id, dana.id, administrator=True)
    assert (await idp.get(base, headers=bearer(token))).status_code == 200
    assert (
        await idp.patch(root_url, headers=bearer(token), json={"mfa": "required"})
    ).status_code == 200
    assert (await idp.post(f"{root_url}/keys/rotate", headers=bearer(token))).status_code == 204
