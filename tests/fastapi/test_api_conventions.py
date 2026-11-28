# SPDX-License-Identifier: Apache-2.0
"""API conventions: error shape for unknown routes and crashes, version header, caching of the
public documents, and the additive routes and parameters (API-004/006/007/009/012/013/020/300/320)."""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from flows import ISSUER_HOST, authorize_params
from http_helpers import PW, bearer, bootstrap, build, make_user, signed_in
from qauth.models import User

Factory = async_sessionmaker[AsyncSession]


@pytest.fixture
async def web(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)

    @app.get("/auth/boom")
    async def boom() -> None:
        raise RuntimeError("secret detail")

    @app.get("/elsewhere-boom")
    async def elsewhere_boom() -> None:
        raise RuntimeError("x")

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def test_unknown_routes_wrong_methods_and_crashes_answer_in_the_error_shape(web) -> None:  # type: ignore[no-untyped-def]
    r = await web.get("/auth/no-such-route")
    assert r.status_code == 404 and r.json() == {"error": {"code": "not_found"}}
    r = await web.post("/auth/jwks")
    assert r.status_code == 405 and r.json()["error"]["code"] == "method_not_allowed"
    assert "allow" in r.headers
    r = await web.get("/auth/boom")
    assert r.status_code == 500 and r.json() == {"error": {"code": "internal_error"}}
    assert "secret detail" not in r.text
    # the product's own routes keep the framework's answers
    assert (await web.get("/no-such-route")).json() == {"detail": "Not Found"}
    assert (await web.get("/elsewhere-boom")).text == "Internal Server Error"


async def test_every_answer_carries_the_api_version_and_public_documents_are_cacheable(web) -> None:  # type: ignore[no-untyped-def]
    assert (await web.get("/auth/jwks")).headers["x-qauth-api"] == "1"
    assert (await web.get("/auth/no-such-route")).headers["x-qauth-api"] == "1"
    assert "x-qauth-api" not in (await web.get("/open")).headers
    for path in ("/auth/jwks", "/auth/oidc/.well-known/openid-configuration"):
        assert (await web.get(path)).headers["cache-control"] == "public, max-age=60", path
    assert (await web.get("/auth/me")).headers["cache-control"] == "no-store"


async def test_authorize_takes_a_form_post_and_sends_a_signed_out_person_to_sign_in(web) -> None:  # type: ignore[no-untyped-def]
    from flows import app_in

    await bootstrap(web)
    client = await app_in(web, "Shop")
    params = authorize_params(client.client_id)
    got = await web.get("/auth/oidc/authorize", params=params)
    posted = await web.post("/auth/oidc/authorize", data=params)
    assert got.status_code == posted.status_code == 302
    assert (
        posted.headers["location"].startswith("/login?client_id=")
        or "/login" in posted.headers["location"]
    )
    assert "next=" in posted.headers["location"] and "code_challenge" in posted.headers["location"]


async def test_logout_and_userinfo_answer_each_method_separately(web) -> None:  # type: ignore[no-untyped-def]
    assert (await web.get("/auth/oidc/userinfo")).status_code == 401
    assert (await web.post("/auth/oidc/userinfo")).status_code == 401
    assert (await web.get("/auth/oidc/logout")).status_code in (302, 400)
    assert (await web.post("/auth/oidc/logout", data={})).status_code in (302, 400)
    assert (await web.put("/auth/oidc/userinfo")).status_code == 405
    ops = web.kit.router.routes
    ids = [r.name for r in ops if hasattr(r, "methods")]
    assert len(ids) == len(
        set(zip(ids, [tuple(sorted(r.methods)) for r in ops if hasattr(r, "methods")], strict=True))
    )


async def test_a_role_is_removed_with_query_parameters_or_the_old_body(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    target = await make_user(web, "plain@example.com", must_change_password=False)
    admin = await signed_in(web)
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    body = {
        "user_id": str(target.id),
        "role": "member",
        "scope_type": "workspace",
        "scope_id": "w1",
    }
    for how in ("query", "body"):
        assert (
            await web.post("/auth/admin/roles/assignments", headers=bearer(admin), json=body)
        ).status_code == 201
        if how == "query":
            r = await web.delete(
                "/auth/admin/roles/assignments", headers=bearer(admin), params=body
            )
        else:
            r = await web.request(
                "DELETE", "/auth/admin/roles/assignments", headers=bearer(admin), json=body
            )
        assert r.status_code == 204, (how, r.text)
        listed = (
            await web.get(
                f"/auth/admin/roles/assignments?user_id={target.id}", headers=bearer(admin)
            )
        ).json()
        assert listed == []
    # neither: refused
    assert (
        await web.delete("/auth/admin/roles/assignments", headers=bearer(admin))
    ).status_code == 422


async def test_scope_types_are_checked_for_shape(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    target = await make_user(web, "plain@example.com", must_change_password=False)
    admin = await signed_in(web)
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    for bad in ("Work Space", "9lives", "a/b"):
        body = {"user_id": str(target.id), "role": "member", "scope_type": bad, "scope_id": "w"}
        r = await web.post("/auth/admin/roles/assignments", headers=bearer(admin), json=body)
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_request", bad


async def test_an_account_is_erased_with_post_as_well_as_delete(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    await make_user(web, "plain@example.com", must_change_password=False)
    token = await signed_in(web, "plain@example.com")
    await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    r = await web.post("/auth/me/delete", headers=bearer(token), json={"password": PW})
    assert r.status_code == 204, r.text
    async with web.factory() as s:
        from sqlalchemy import select

        assert (
            await s.execute(select(User).where(User.email == "plain@example.com"))
        ).first() is None


async def test_the_committed_openapi_spec_matches_the_routes(web) -> None:  # type: ignore[no-untyped-def]
    """API-001: docs/openapi.json is the route reference. After a route change, regenerate it with
    `make openapi` (UPDATE_OPENAPI=1 scripts/test.sh, which forwards it as QAUTH_UPDATE_OPENAPI), which also refreshes docs/site."""
    import json
    import os
    from pathlib import Path

    spec = web.app_.openapi() if hasattr(web, "app_") else None
    if spec is None:
        spec = web._transport.app.openapi()
    paths = {p: v for p, v in spec["paths"].items() if p.startswith("/auth") and p != "/auth/boom"}
    mine = {
        "openapi": spec["openapi"],
        "info": {"title": "QAuth HTTP API", "version": "1"},
        "paths": paths,
        "components": spec.get("components", {}),
    }
    target = Path(__file__).resolve().parents[2] / "docs" / "openapi.json"
    text = json.dumps(mine, indent=1, sort_keys=True) + "\n"
    if os.environ.get("QAUTH_UPDATE_OPENAPI"):
        target.write_text(text)
    assert target.read_text() == text, (
        "docs/openapi.json is out of date (see this test's docstring)"
    )
