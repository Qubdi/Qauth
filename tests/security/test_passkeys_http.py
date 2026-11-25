# SPDX-License-Identifier: Apache-2.0
import httpx
import pytest

from http_helpers import PW, Factory, bearer, bootstrap, build, signed_in
from virtual_authenticator import VirtualAuthenticator


@pytest.fixture
async def web(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(public_url="https://app.example.com")
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


async def step_up(web, token) -> None:  # type: ignore[no-untyped-def]
    assert (
        await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    ).status_code == 200


async def enroll_key(web, token):  # type: ignore[no-untyped-def]
    key = VirtualAuthenticator()
    opts = await web.post("/auth/webauthn/register-options", headers=bearer(token))
    assert opts.status_code == 200, opts.text
    reg = await web.post(
        "/auth/webauthn/register",
        headers=bearer(token),
        json={
            "state": opts.json()["state"],
            "credential": key.create(opts.json()["options"]),
            "name": "Laptop",
        },
    )
    assert reg.status_code == 201, reg.text
    return key, reg.json()


async def test_the_key_endpoints_and_a_browser_login_with_a_key(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    assert (await web.post("/auth/webauthn/register-options", headers=bearer(token))).json()[
        "error"
    ]["code"] == "step_up_required"
    await step_up(web, token)
    key, registered = await enroll_key(web, token)
    assert len(registered["recovery_codes"]) == 10
    listed = (await web.get("/auth/webauthn", headers=bearer(token))).json()
    assert (
        [k["name"] for k in listed] == ["Laptop"]
        and "public_key" not in str(listed)
        and key.id not in str(listed)
    )

    web.cookies.clear()
    r = await web.post("/auth/login", json={"email": "root@example.com", "password": PW})
    body = r.json()
    assert body["status"] == "mfa_required" and body["methods"] == ["webauthn", "recovery"]
    assert body["webauthn_options"]["allowCredentials"][0]["id"] == key.id
    bad = await web.post(
        "/auth/mfa/verify",
        json={
            "ticket": body["mfa_ticket"],
            "webauthn": key.get(body["webauthn_options"], origin="https://evil.example.com"),
        },
    )
    assert bad.status_code == 401 and bad.json() == {"error": {"code": "invalid_credentials"}}
    good = await web.post(
        "/auth/mfa/verify",
        json={"ticket": body["mfa_ticket"], "webauthn": key.get(body["webauthn_options"])},
    )
    assert good.status_code == 200, good.text
    assert good.json()["status"] == "ok"
    assert any("qauth_refresh=" in h for h in good.headers.get_list("set-cookie"))
    codes = registered["recovery_codes"]
    again = (
        await web.post("/auth/login", json={"email": "root@example.com", "password": PW})
    ).json()
    by_code = await web.post(
        "/auth/mfa/verify", json={"ticket": again["mfa_ticket"], "code": codes[0]}
    )
    assert by_code.status_code == 200  # recovery codes work for a key-only account


async def test_step_up_and_removal_with_a_key_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    await step_up(web, token)
    key, _ = await enroll_key(web, token)
    web.q.clock.advance(minutes=6)  # the step-up from before is stale
    password_only = await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
    assert (
        password_only.status_code == 401 and password_only.json()["error"]["code"] == "mfa_required"
    )
    ao = (await web.post("/auth/webauthn/assertion-options", headers=bearer(token))).json()
    ok = await web.post(
        "/auth/step-up",
        headers=bearer(token),
        json={"password": PW, "webauthn_state": ao["state"], "webauthn": key.get(ao["options"])},
    )
    assert ok.status_code == 200
    key_id = (await web.get("/auth/webauthn", headers=bearer(token))).json()[0]["id"]
    assert (await web.delete(f"/auth/webauthn/{key_id}", headers=bearer(token))).status_code == 204
    assert (await web.get("/auth/webauthn", headers=bearer(token))).json() == []
    assert (await web.delete(f"/auth/webauthn/{key_id}", headers=bearer(token))).status_code == 404
    assert (await web.post("/auth/webauthn/assertion-options", headers=bearer(token))).json()[
        "error"
    ]["code"] == "no_security_keys"


async def test_malformed_credentials_are_refused_cleanly(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    await step_up(web, token)
    opts = (await web.post("/auth/webauthn/register-options", headers=bearer(token))).json()
    for credential in ({}, {"id": 1}, {"id": "x", "response": "not-an-object"}, {"id": "x\u0000"}):
        r = await web.post(
            "/auth/webauthn/register",
            headers=bearer(token),
            json={"state": opts["state"], "credential": credential, "name": "x"},
        )
        assert r.status_code in (400, 401, 422), (credential, r.status_code)
        assert "Traceback" not in r.text
    assert (await web.get("/auth/webauthn", headers=bearer(token))).json() == []
