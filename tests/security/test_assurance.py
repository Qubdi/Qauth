# SPDX-License-Identifier: Apache-2.0
"""Assurance levels: a session is aal1 (one factor) or aal2 (two), never more than it proved."""

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, code_at, get_code, register, sign_in_here, token, verify_id_token
from http_helpers import PW, Factory, bearer, build, csrf
from qauth import Principal
from qauth.models import AuthSession
from qauth.security.assurance import acr_for, amr_for, level_for


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)

    from typing import Annotated

    from fastapi import Depends

    strong_dep = Depends(kit.require_aal(2))

    @app.get("/strong")
    async def strong(p: Annotated[Principal, strong_dep]) -> dict[str, str]:
        return {"who": p.email}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


def test_a_method_earns_only_the_level_it_proved() -> None:
    assert level_for("password") == 1 and level_for("sso:okta") == 1
    assert level_for("password+totp") == 2 and level_for("password+webauthn") == 2
    assert amr_for("password") == ["pwd"] and amr_for("sso:okta") == ["fed"]
    assert amr_for("password+totp", 2) == ["pwd", "otp"]
    assert amr_for("password+webauthn", 2) == ["pwd", "hwk"]
    assert amr_for("password", 2) == ["pwd", "mfa"]  # raised later by a step-up with a code
    assert acr_for(1) == "aal1" and acr_for(2) == "aal2" and acr_for(0) == "aal1"


async def enroll(idp, access):  # type: ignore[no-untyped-def]
    await idp.post("/auth/step-up", headers=bearer(access), json={"password": PW})
    r = await idp.post("/auth/mfa/enroll", headers=bearer(access))
    secret = r.json()["secret"]
    r = await idp.post(
        "/auth/mfa/confirm", headers=bearer(access), json={"code": code_at(secret, idp.q.clock)}
    )
    assert r.status_code == 200, r.text
    return secret


async def test_sign_in_levels_show_in_me_and_in_the_id_token(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    await sign_in_here(idp)
    access = (await idp.post("/auth/refresh", headers=csrf(idp))).json()["access_token"]
    me = (await idp.get("/auth/me", headers=bearer(access))).json()
    assert me["aal"] == 1 and me["aal_possible"] == 1
    body = (await token(idp, client, secret, await get_code(idp, client.client_id))).json()
    claims = verify_id_token(idp, body["id_token"], client.client_id)
    assert claims["acr"] == "aal1" and claims["amr"] == ["pwd"]
    doc = (await idp.get("/auth/oidc/.well-known/openid-configuration")).json()
    assert doc["acr_values_supported"] == ["aal1", "aal2"] and "amr" in doc["claims_supported"]


async def test_a_second_factor_at_sign_in_gives_aal2(idp) -> None:  # type: ignore[no-untyped-def]
    client, secret = await register(idp)
    await sign_in_here(idp)
    access = (await idp.post("/auth/refresh", headers=csrf(idp))).json()["access_token"]
    totp = await enroll(idp, access)
    idp.cookies.clear()
    first = (
        await idp.post(
            "/auth/login",
            json={"email": "ann@example.com", "password": PW, "client_id": idp.last_client},
        )
    ).json()
    assert "ticket" in first or "mfa_ticket" in first
    ticket = first.get("ticket") or first["mfa_ticket"]
    idp.q.clock.advance(seconds=60)
    r = await idp.post(
        "/auth/mfa/verify",
        json={"ticket": ticket, "code": code_at(totp, idp.q.clock)},
    )
    assert r.status_code == 200, r.text
    me = (await idp.get("/auth/me", headers=bearer(r.json()["access_token"]))).json()
    assert me["aal"] == 2 and me["aal_possible"] == 2
    body = (await token(idp, client, secret, await get_code(idp, client.client_id))).json()
    claims = verify_id_token(idp, body["id_token"], client.client_id)
    assert claims["acr"] == "aal2" and claims["amr"] == ["pwd", "otp"]


async def test_require_aal_tells_someone_to_enroll_or_to_step_up(idp) -> None:  # type: ignore[no-untyped-def]
    await sign_in_here(idp)
    access = (await idp.post("/auth/refresh", headers=csrf(idp))).json()["access_token"]
    r = await idp.get("/strong", headers=bearer(access))
    assert r.status_code == 403 and r.json()["error"]["code"] == "mfa_enrollment_required"
    totp = await enroll(idp, access)
    # enrolling does not change what this session proved at sign-in
    async with idp.factory() as s:
        for sess in (await s.execute(select(AuthSession))).scalars():
            sess.aal = 1
        await s.commit()
    r = await idp.get("/strong", headers=bearer(access))
    assert r.status_code == 403 and r.json()["error"]["code"] == "aal2_required"
    # a step-up that includes the second factor raises the session to aal2
    idp.q.clock.advance(seconds=60)
    r = await idp.post(
        "/auth/step-up",
        headers=bearer(access),
        json={"password": PW, "mfa_code": code_at(totp, idp.q.clock)},
    )
    assert r.status_code == 200, r.text
    assert (await idp.get("/strong", headers=bearer(access))).status_code == 200
    assert (await idp.get("/auth/me", headers=bearer(access))).json()["aal"] == 2


def test_a_code_mailed_to_the_address_is_not_a_second_factor() -> None:
    """SEC-113: `password+email` stays at aal1 and says `pwd` only."""
    from qauth.security.assurance import amr_for, level_for

    assert level_for("password+email") == 1 and amr_for("password+email") == ["pwd"]
    assert level_for("password+totp") == 2 and amr_for("password+totp", 2) == ["pwd", "otp"]
