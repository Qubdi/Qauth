# SPDX-License-Identifier: Apache-2.0
import httpx
import pytest

from http_helpers import PW, Factory, bearer, bootstrap, build, make_user, signed_in
from qauth import RequestContext, Scope
from qauth.errors import AuthError, InvalidToken

SECRET = "introspection-shared-secret-12345"
HOME = RequestContext(ip="198.51.100.1")


@pytest.fixture
async def web(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(introspection_secret=SECRET)
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


async def ask(web, token: str, secret: str = SECRET):  # type: ignore[no-untyped-def]
    return await web.post("/auth/introspect", headers=bearer(secret), json={"token": token})


async def test_a_valid_session_token_is_described(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    user = await make_user(web, "ann@example.com", must_change_password=False)
    async with web.factory() as s:
        await web.q.rbac.assign(s, user.id, "member", Scope("workspace", "w1"))
    token = await signed_in(web, "ann@example.com")
    r = await ask(web, token)
    assert r.status_code == 200
    body = r.json()
    assert (
        body["active"] is True
        and body["sub"] == str(user.id)
        and body["email"] == "ann@example.com"
    )
    assert (
        body["token_type"] == "user" and body["is_admin"] is False and body["restricted"] is False
    )
    assert body["roles"] == [{"role": "member", "scope_type": "workspace", "scope_id": "w1"}]
    assert body["sid"]
    assert "password" not in str(body) and "hash" not in str(body)


async def test_revocation_is_seen_at_once_not_after_the_token_expires(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    assert (await ask(web, token)).json()["active"] is True
    await web.post("/auth/logout-all", headers=bearer(token))
    assert (await ask(web, token)).json() == {"active": False}  # the point of introspection


async def test_everything_that_is_not_valid_looks_the_same(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    refresh = web.cookies.get("qauth_refresh")
    web.q.clock.advance(minutes=11)
    answers = {
        (r.status_code, r.text)
        for r in [
            await ask(web, token),  # expired
            await ask(web, "garbage"),
            await ask(web, ""),
            await ask(web, refresh),  # a refresh token is not an access token
            await ask(web, "q_abcdefgh_nope"),  # an API token that does not exist
        ]
    }
    assert answers == {(200, '{"active":false}')}


async def test_api_tokens_are_described_with_their_scopes(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    access = await signed_in(web)
    await web.post("/auth/step-up", headers=bearer(access), json={"password": PW})
    created = await web.post(
        "/auth/api-tokens",
        headers=bearer(access),
        json={
            "name": "ci",
            "scopes": ["qauth.audit.read"],
            "bound_scope_type": "workspace",
            "bound_scope_id": "w1",
        },
    )
    body = (await ask(web, created.json()["token"])).json()
    assert body["active"] is True and body["token_type"] == "token"
    assert body["scopes"] == ["qauth.audit.read"] and body["bound_scope"] == {
        "type": "workspace",
        "id": "w1",
    }
    assert "sid" not in body


async def test_the_caller_must_know_the_shared_secret(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    for headers in ({}, bearer("wrong-secret"), bearer(token), {"Authorization": "Basic abc"}):
        r = await web.post("/auth/introspect", headers=headers, json={"token": token})
        assert r.status_code == 401 and r.json() == {"error": {"code": "invalid_token"}}
    assert (await ask(web, token)).status_code == 200


async def test_it_does_not_exist_unless_a_secret_is_configured(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        r = await c.post("/auth/introspect", headers=bearer("anything"), json={"token": "x"})
    assert r.status_code == 404 and r.json() == {"error": {"code": "not_available"}}


async def test_guessing_the_secret_is_throttled(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(introspection_secret=SECRET, login_attempts=3)
    async with session_factory() as s:
        for _ in range(3):
            with pytest.raises(InvalidToken):
                await q.introspection.check_caller(s, "guess", HOME)
        with pytest.raises(AuthError) as err:  # locked: a wrong guess is refused with 429
            await q.introspection.check_caller(s, "guess", HOME)
        assert err.value.status == 429
        await q.introspection.check_caller(
            s, SECRET, HOME
        )  # SEC-435: the right secret still passes
        await q.introspection.check_caller(
            s, SECRET, RequestContext(ip="192.0.2.8")
        )  # others are fine


async def test_impersonation_is_visible_to_other_products(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(introspection_secret=SECRET, impersonation_enabled=True)
    async with session_factory() as s:
        admin = await q.accounts.create_user(
            s, email="root@example.com", password=PW, is_admin=True, must_change_password=False
        )
        ann = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        login = await q.sessions.login(s, email="root@example.com", password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        await q.stepup.perform(s, principal, password=PW)
        fresh = await q.sessions.authenticate(s, login.tokens.access_token)
        result = await q.impersonation.start(s, fresh, ann.id, reason="support ticket 123456")
        answer = await q.introspection.introspect(s, result.access_token)
        assert answer["sub"] == str(ann.id) and answer["imp"] == str(
            admin.id
        )  # products can show a banner
