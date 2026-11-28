# SPDX-License-Identifier: Apache-2.0
"""PRIV-305 (privacy and terms links in /auth/config) and PRIV-312 (PATCH /auth/me)."""

import httpx
import pytest
from sqlalchemy import select

from http_helpers import Factory, bearer, bootstrap, build, make_user, signed_in
from qauth import QauthConfig
from qauth.models import AuditLog


@pytest.fixture
async def web(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(
        impersonation_enabled=True,
        privacy_url="https://example.com/privacy",
        terms_url="https://example.com/terms",
    )
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


def test_link_urls_must_be_absolute_https_without_credentials() -> None:
    secret = "k" * 32
    for field in ("privacy_url", "terms_url"):
        for bad in (
            "example.com/privacy",
            "http://example.com/privacy",
            "https://u:p@example.com/x",
            "javascript:alert(1)",
            "https://",
            "https://example.com/" + "a" * 500,
        ):
            with pytest.raises(ValueError, match=field):
                QauthConfig(secret_key=secret, **{field: bad})  # type: ignore[arg-type]
        ok = QauthConfig(secret_key=secret, **{field: "http://localhost:3000/p"})  # type: ignore[arg-type]
        assert getattr(ok, field) == "http://localhost:3000/p"
    assert QauthConfig(secret_key=secret).privacy_url is None


async def test_config_carries_the_links(web, make_qauth) -> None:  # type: ignore[no-untyped-def]
    body = (await web.get("/auth/config")).json()
    assert body["privacy_url"] == "https://example.com/privacy"
    assert body["terms_url"] == "https://example.com/terms"


async def test_config_links_are_null_when_unset(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    app, _ = build(make_qauth(), session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        body = (await c.get("/auth/config")).json()
    assert body["privacy_url"] is None and body["terms_url"] is None


async def test_a_person_corrects_their_display_name(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    r = await web.patch("/auth/me", headers=bearer(token), json={"display_name": "  Ann Lee  "})
    assert r.status_code == 200 and r.json()["display_name"] == "Ann Lee"
    assert (await web.get("/auth/me", headers=bearer(token))).json()["user"][
        "display_name"
    ] == "Ann Lee"
    async with web.factory() as s:
        rows = (await s.scalars(select(AuditLog).where(AuditLog.event == "user.updated"))).all()
    assert len(rows) == 1


async def test_display_name_edit_is_limited_validated_and_needs_a_session(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    assert (
        await web.patch("/auth/me", headers=bearer(token), json={"display_name": "x" * 201})
    ).status_code == 422
    assert (await web.patch("/auth/me", json={"display_name": "A"})).status_code == 401
    assert (
        await web.patch("/auth/me", headers=bearer(token), json={"display_name": "A"})
    ).status_code == 200
    again = await web.patch("/auth/me", headers=bearer(token), json={"display_name": "B"})
    assert again.status_code == 429 and again.json()["error"]["code"] == "rate_limited"


async def test_an_impersonated_session_cannot_change_the_name(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    ann = await make_user(web, "ann@example.com", must_change_password=False)
    admin = await signed_in(web)
    from http_helpers import PW

    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    r = await web.post(
        f"/auth/admin/users/{ann.id}/impersonate",
        headers=bearer(admin),
        json={"reason": "Investigating support ticket 4711"},
    )
    token = r.json()["access_token"]
    r = await web.patch("/auth/me", headers=bearer(token), json={"display_name": "Hacked"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "not_while_impersonating"
