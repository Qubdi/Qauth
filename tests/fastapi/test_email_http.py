# SPDX-License-Identifier: Apache-2.0
import re

import httpx
import pytest
from sqlalchemy import select

from http_helpers import NEW, PW, Factory, bearer, bootstrap, build, login, make_user, signed_in
from qauth.email import MemoryMailer
from qauth.models import OutboxMessage


@pytest.fixture
async def web(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(mailer=MemoryMailer(), public_url="https://app.example.com")
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


@pytest.fixture
def q(make_qauth):  # type: ignore[no-untyped-def]
    """SRV-050: the email test needs a public_url, or its links would be relative."""
    return make_qauth(public_url="https://app.example.com")


@pytest.fixture
async def plain(q, session_factory: Factory):  # type: ignore[no-untyped-def]
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


async def last_token(web, to: str) -> str:  # type: ignore[no-untyped-def]
    async with web.factory() as s:
        rows = (
            (
                await s.execute(
                    select(OutboxMessage)
                    .where(OutboxMessage.to_address == to)
                    .order_by(OutboxMessage.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
    return re.search(r"(?:token|invite)=([\w-]+)", rows[0].body).group(1)  # type: ignore[union-attr]


async def test_config_reports_email_and_forgot_is_unavailable_without_it(plain) -> None:  # type: ignore[no-untyped-def]
    assert (await plain.get("/auth/config")).json()["email"] is False
    r = await plain.post("/auth/forgot-password", json={"email": "a@b.co"})
    assert r.status_code == 404 and r.json() == {"error": {"code": "not_available"}}


async def test_an_emailed_invitation_link_is_not_shown_to_its_creator(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    mailed = await web.post(
        "/auth/invitations",
        headers=bearer(admin),
        json={"email": "new@example.com", "send_email": True},
    )
    assert mailed.status_code == 201 and mailed.json()["token"] is None
    token = await last_token(web, "new@example.com")  # only the mailbox has it
    web.cookies.clear()
    made = await web.post(
        "/auth/register", json={"token": token, "email": "new@example.com", "password": PW}
    )
    assert made.status_code == 201
    # a link shown to the creator (not emailed) still comes back, and its holder is not trusted
    admin = await signed_in(web)
    shown = await web.post(
        "/auth/invitations", headers=bearer(admin), json={"email": "x@example.com"}
    )
    assert shown.json()["token"]


async def test_forgot_and_reset_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    assert (await web.get("/auth/config")).json()["password_reset"] is True
    answers = {
        (r.status_code, r.text)
        for r in [
            await web.post("/auth/forgot-password", json={"email": "root@example.com"}),
            await web.post("/auth/forgot-password", json={"email": "nobody@example.com"}),
        ]
    }
    assert answers == {(202, '{"status":"ok"}')}  # an existing and a missing account look alike
    token = await last_token(web, "root@example.com")
    bad = await web.post("/auth/reset-password", json={"token": token, "new_password": "short"})
    assert bad.status_code == 422 and bad.json()["error"]["rules"] == [
        "min_length",
        "uppercase",
        "number",
        "symbol",
    ]
    ok = await web.post("/auth/reset-password", json={"token": token, "new_password": NEW})
    assert ok.status_code == 204
    again = await web.post("/auth/reset-password", json={"token": token, "new_password": NEW + "x"})
    assert again.status_code == 400 and again.json() == {"error": {"code": "link_invalid"}}
    assert (await login(web, password=NEW)).status_code == 200


async def test_verify_email_and_resend_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    await make_user(web, "ann@example.com", must_change_password=False)
    token = await signed_in(web, "ann@example.com")
    web.q.clock.advance(seconds=1)  # a later message, so "the newest" is unambiguous
    assert (await web.post("/auth/resend-verification", headers=bearer(token))).status_code == 202
    link = await last_token(web, "ann@example.com")
    assert (await web.post("/auth/verify-email", json={"token": link})).status_code == 204
    assert (await web.post("/auth/verify-email", json={"token": link})).status_code == 400
    admin = await signed_in(web)
    users = (await web.get("/auth/admin/users?search=ann", headers=bearer(admin))).json()["items"]
    assert users[0]["email_verified"] is True


async def test_resend_verification_is_throttled_per_person(web) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import func, select

    from qauth.models import OutboxMessage

    await bootstrap(web)
    await make_user(web, "ann@example.com", must_change_password=False)
    token = await signed_in(web, "ann@example.com")

    async def sent() -> int:
        async with web.factory() as s:
            return (
                await s.execute(
                    select(func.count())
                    .select_from(OutboxMessage)
                    .where(OutboxMessage.to_address == "ann@example.com")
                )
            ).scalar_one()

    before = await sent()
    for _ in range(3):
        assert (
            await web.post("/auth/resend-verification", headers=bearer(token))
        ).status_code == 202
    assert await sent() == before + 1
    web.q.clock.advance(seconds=61)
    assert (await web.post("/auth/resend-verification", headers=bearer(token))).status_code == 202


async def test_email_change_over_http(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    token = await signed_in(web)
    r = await web.post(
        "/auth/email-change",
        headers=bearer(token),
        json={"new_email": "new@example.com", "password": PW},
    )
    assert r.status_code == 202
    link = await last_token(web, "new@example.com")
    assert (await web.post("/auth/confirm-email-change", json={"token": link})).status_code == 204
    assert (await login(web, "new@example.com")).status_code == 200


async def test_admin_email_settings_need_permission_and_step_up_and_hide_the_password(
    plain,
) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(plain)
    admin = await signed_in(plain)
    body = {
        "host": "127.0.0.1",
        "port": 1,
        "sender": "noreply@example.com",
        "password": "hunter2hunter2",
        "security": "none",
    }
    blocked = await plain.put("/auth/admin/email", headers=bearer(admin), json=body)
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "step_up_required"
    assert (
        await plain.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    ).status_code == 200
    assert (
        await plain.put("/auth/admin/email", headers=bearer(admin), json=body)
    ).status_code == 200
    shown = (await plain.get("/auth/admin/email", headers=bearer(admin))).json()
    assert (
        shown["host"] == "127.0.0.1" and shown["password_set"] is True and shown["enabled"] is False
    )
    assert "hunter2" not in str(shown)
    failed = await plain.post(
        "/auth/admin/email/test", headers=bearer(admin), json={"to": "a@example.com"}
    )
    assert failed.status_code == 502 and failed.json()["error"]["code"] == "smtp_test_failed"
    assert (await plain.get("/auth/config")).json()["email"] is False
    assert (await plain.delete("/auth/admin/email", headers=bearer(admin))).status_code == 204


async def test_admin_reset_link_endpoint(plain) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(plain)
    user = await make_user(plain, "ann@example.com", must_change_password=False)
    admin = await signed_in(plain)
    assert (
        await plain.post(f"/auth/admin/users/{user.id}/reset-link", headers=bearer(admin))
    ).status_code == 403
    await plain.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    link = (
        await plain.post(f"/auth/admin/users/{user.id}/reset-link", headers=bearer(admin))
    ).json()["link"]
    token = link.split("token=")[1]
    assert (
        await plain.post("/auth/reset-password", json={"token": token, "new_password": NEW})
    ).status_code == 204
    assert (await login(plain, "ann@example.com", NEW)).status_code == 200


async def test_open_sign_up_gives_no_role_and_still_waits_for_the_mailbox(web) -> None:  # type: ignore[no-untyped-def]
    from qauth.models import RoleAssignment

    async def roles() -> list[str]:
        async with web.factory() as s:
            return list((await s.execute(select(RoleAssignment.role))).scalars().all())

    await bootstrap(web)
    before = await roles()
    async with web.factory() as s:
        await web.q.signup.update(s, mode="open")
    made = await web.post(
        "/auth/register", json={"email": "new@example.com", "password": PW, "display_name": "N"}
    )
    assert made.status_code == 201
    link = await last_token(web, "new@example.com")
    assert (await web.post("/auth/verify-email", json={"token": link})).status_code == 204
    assert (await web.post("/auth/verify-email", json={"token": link})).status_code == 400
    assert await roles() == before  # QAuth only says who the person is


async def test_an_administrator_invitation_needs_a_step_up(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    admin = await signed_in(web)
    r = await web.post("/auth/invitations", headers=bearer(admin), json={"make_admin": True})
    assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
    await web.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    ok = await web.post("/auth/invitations", headers=bearer(admin), json={"make_admin": True})
    assert ok.status_code == 201
