# SPDX-License-Identifier: Apache-2.0
"""/auth/mfa/recovery-codes and /auth/mfa/disable over HTTP."""

import httpx
import pytest

from flows import code_at
from http_helpers import PW, Factory, bearer, bootstrap, build, signed_in
from qauth.email import MemoryMailer


@pytest.fixture
async def web(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(impersonation_enabled=True, mailer=MemoryMailer())
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


async def enrolled(web, access) -> str:  # type: ignore[no-untyped-def]
    await web.post("/auth/step-up", headers=bearer(access), json={"password": PW})
    secret = (await web.post("/auth/mfa/enroll", headers=bearer(access))).json()["secret"]
    r = await web.post(
        "/auth/mfa/confirm", headers=bearer(access), json={"code": code_at(secret, web.q.clock)}
    )
    assert r.status_code == 200, r.text
    return secret


async def test_new_recovery_codes_need_a_current_code(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    access = await signed_in(web)
    # without MFA there is nothing to regenerate
    r = await web.post("/auth/mfa/recovery-codes", headers=bearer(access), json={"code": "123456"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "mfa_not_enabled"
    secret = await enrolled(web, access)
    r = await web.post("/auth/mfa/recovery-codes", headers=bearer(access), json={"code": "000000"})
    assert r.status_code >= 400 and "recovery_codes" not in r.json()
    r = await web.post("/auth/mfa/recovery-codes", headers=bearer(access), json={})
    assert r.status_code == 422
    r = await web.post(
        "/auth/mfa/recovery-codes",
        headers=bearer(access),
        json={"code": code_at(secret, web.q.clock, 1)},
    )
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) >= 1


async def test_turning_mfa_off_needs_the_password_and_a_code(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    access = await signed_in(web)
    secret = await enrolled(web, access)
    code = code_at(secret, web.q.clock, 1)  # the current step was used to confirm
    r = await web.post(
        "/auth/mfa/disable", headers=bearer(access), json={"password": "wrong", "code": code}
    )
    assert r.status_code >= 400
    r = await web.post(
        "/auth/mfa/disable", headers=bearer(access), json={"password": PW, "code": "000000"}
    )
    assert r.status_code >= 400
    me = (await web.get("/auth/me", headers=bearer(access))).json()
    assert me["user"]["mfa_enabled"] is True
    r = await web.post(
        "/auth/mfa/disable", headers=bearer(access), json={"password": PW, "code": code}
    )
    assert r.status_code == 204, r.text
    r = await web.post(
        "/auth/mfa/disable", headers=bearer(access), json={"password": PW, "code": code}
    )
    assert r.status_code in (401, 409)  # other sessions end, or MFA is already off


async def test_an_impersonated_session_cannot_touch_mfa(web) -> None:  # type: ignore[no-untyped-def]
    from http_helpers import make_user

    await bootstrap(web)
    ann = await make_user(web, "ann@example.com", must_change_password=False)
    admin = await signed_in(web)
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    r = await web.post(
        f"/auth/admin/users/{ann.id}/impersonate",
        headers=bearer(admin),
        json={"reason": "Investigating support ticket 4711"},
    )
    token = r.json()["access_token"]
    for path, body in (
        ("/auth/mfa/recovery-codes", {"code": "123456"}),
        ("/auth/mfa/disable", {"password": PW, "code": "123456"}),
    ):
        r = await web.post(path, headers=bearer(token), json=body)
        assert r.status_code == 403 and r.json()["error"]["code"] == "not_while_impersonating", path
