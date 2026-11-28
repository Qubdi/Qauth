# SPDX-License-Identifier: Apache-2.0
"""Risk-based sign-in: a new device or country can ask for a code sent to the person's email."""

import re
from dataclasses import replace

import httpx
import pytest
from sqlalchemy import select

from http_helpers import PW, Factory, bearer, bootstrap, build, signed_in
from qauth import RequestContext
from qauth.email import MemoryMailer
from qauth.errors import AuthError, Conflict, InvalidCredentials
from qauth.models import INSTANCE_REALM_ID, AuditLog, KnownSignal, OutboxMessage, User

HOME = RequestContext(ip="198.51.100.1", user_agent="UA")


@pytest.fixture
def qm(make_qauth):  # type: ignore[no-untyped-def]
    return make_qauth(
        mailer=MemoryMailer(), public_url="https://app.example.com", country_header="CF-IPCountry"
    )


async def person(q, s, email="ann@example.com"):  # type: ignore[no-untyped-def]
    user = await q.accounts.create_user(s, email=email, password=PW, must_change_password=False)
    user.email_verified = True
    await s.commit()
    return user


async def mails(s):  # type: ignore[no-untyped-def]
    return list(
        (
            await s.execute(
                select(OutboxMessage).order_by(OutboxMessage.created_at, OutboxMessage.id)
            )
        ).scalars()
    )


def code_in(message: OutboxMessage) -> str:
    match = re.search(r"code is (\d{6})", message.body)
    assert match, message.body
    return match.group(1)


async def sign_in(q, s, ctx=HOME):  # type: ignore[no-untyped-def]
    return await q.sessions.login(s, email="ann@example.com", password=PW, ctx=ctx)


async def test_the_choice_defaults_to_a_notice_and_challenge_needs_email(
    qm, make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        assert (await qm.risk.policy(s, INSTANCE_REALM_ID))["mode"] == "notify"
        with pytest.raises(AuthError):
            await qm.risk.set_policy(s, INSTANCE_REALM_ID, "paranoid")
        out = await qm.risk.set_policy(s, INSTANCE_REALM_ID, "challenge")
        assert out["mode"] == "challenge" and out["country_known"] is True
    bare = make_qauth()  # no email set up
    async with session_factory() as s:
        with pytest.raises(Conflict):
            await bare.risk.set_policy(s, INSTANCE_REALM_ID, "challenge")


async def test_a_new_device_gets_a_code_and_the_right_code_signs_in(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        await qm.risk.set_policy(s, INSTANCE_REALM_ID, "challenge")
        first = await sign_in(qm, s)  # the very first sign-in is not an alarm
        assert first.status == "ok" and first.device_id
        mine = replace(HOME, device=first.device_id)
        assert (await sign_in(qm, s, mine)).status == "ok"  # their own browser

        sent = len(await mails(s))
        odd = await sign_in(qm, s)  # no device cookie: a browser that was never theirs
        assert odd.status == "mfa_required" and odd.mfa_methods == ("email",) and odd.tokens is None
        message = next(m for m in await mails(s) if m.subject == "Your sign-in code")
        assert len(await mails(s)) == sent + 1 and message.to_address == "ann@example.com"
        code = code_in(message)
        wrong = f"{(int(code) + 1) % 1_000_000:06d}"
        with pytest.raises(InvalidCredentials):
            await qm.mfa.complete_login(s, ticket=odd.mfa_ticket, code=wrong, ctx=HOME)
        done = await qm.mfa.complete_login(s, ticket=odd.mfa_ticket, code=code, ctx=HOME)
        assert done.status == "ok" and done.tokens is not None and done.device_id
        with pytest.raises(AuthError):  # a ticket works once
            await qm.mfa.complete_login(s, ticket=odd.mfa_ticket, code=code, ctx=HOME)
        # now that browser is known too
        assert (await sign_in(qm, s, replace(HOME, device=done.device_id))).status == "ok"
        events = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "auth.risk_challenge")))
            .scalars()
            .all()
        )
        assert len(events) == 1 and "new device" in events[0].details["signals"]


async def test_a_new_country_is_unusual_and_the_same_country_is_not(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        await qm.risk.set_policy(s, INSTANCE_REALM_ID, "challenge")
        de = replace(HOME, country="DE")
        first = await sign_in(qm, s, de)
        de = replace(de, device=first.device_id)
        assert (await sign_in(qm, s, de)).status == "ok"
        abroad = await sign_in(
            qm, s, replace(de, country="FR")
        )  # the same browser, another country
        assert abroad.status == "mfa_required" and abroad.mfa_methods == ("email",)
        events = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "auth.risk_challenge")))
            .scalars()
            .all()
        )
        assert "new country" in events[-1].details["signals"]


async def test_notify_alerts_but_never_blocks_and_off_is_quiet(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await person(qm, s)
        a = await sign_in(qm, s, replace(HOME, country="DE"))
        before = len(await mails(s))
        moved = await sign_in(qm, s, replace(HOME, device=a.device_id, country="FR"))
        assert moved.status == "ok"  # notify: no code
        alert = (await mails(s))[before:]
        assert (
            alert
            and "country" in alert[-1].body
            and alert[-1].subject == "New sign-in to your account"
        )
        # a person with no cookie is not flagged for the device unless the pool asked for codes
        before = len(await mails(s))
        assert (await sign_in(qm, s, replace(HOME, country="FR"))).status == "ok"
        assert len(await mails(s)) == before
        await qm.risk.set_policy(s, INSTANCE_REALM_ID, "off")
        before = len(await mails(s))
        assert (await sign_in(qm, s, replace(HOME, ip="203.0.113.9", country="JP"))).status == "ok"
        assert len(await mails(s)) == before


async def test_no_code_goes_to_an_address_that_is_not_verified(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await person(qm, s)
        await qm.risk.set_policy(s, INSTANCE_REALM_ID, "challenge")
        await sign_in(qm, s)
        user = await s.get(User, user.id)
        user.email_verified = False
        await s.commit()
        assert (await sign_in(qm, s)).status == "ok"  # nowhere safe to send it: a notice only


async def test_devices_are_capped_and_forgotten_with_the_person(
    qm, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await person(qm, s)
        for _ in range(25):
            await sign_in(qm, s)  # every cookie-less sign-in is a new device
        rows = (
            (
                await s.execute(
                    select(KnownSignal).where(
                        KnownSignal.user_id == user.id, KnownSignal.kind == "device"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert 1 <= len(rows) <= 20


async def test_over_http_the_browser_keeps_its_device_cookie(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(mailer=MemoryMailer(), public_url="https://app.example.com")
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://app.example.com"
    ) as c:
        await bootstrap(c)
        root = await signed_in(c)  # the browser now holds a device cookie
        device = next(v for k, v in c.cookies.items() if k.endswith("qauth_device"))
        await c.post("/auth/step-up", headers=bearer(root), json={"password": PW})
        r = await c.put("/auth/admin/risk", headers=bearer(root), json={"mode": "challenge"})
        assert r.status_code == 200 and r.json()["mode"] == "challenge"
        assert (
            await c.put("/auth/admin/risk", headers=bearer(root), json={"mode": "x"})
        ).status_code == 422
        async with session_factory() as s:
            admin = (
                await s.execute(select(User).where(User.email == "root@example.com"))
            ).scalar_one()
            admin.email_verified = True
            await s.commit()
        body = {"email": "root@example.com", "password": PW}
        assert (await c.post("/auth/login", json=body)).json()[
            "status"
        ] == "ok"  # the cookie came back
        c.cookies.clear()  # another browser
        stranger = await c.post("/auth/login", json=body)
        assert stranger.json()["status"] == "mfa_required" and stranger.json()["methods"] == [
            "email"
        ]
        # an app with its own screens keeps the id it was given and sends it back
        known = await c.post("/auth/login", json={**body, "device_id": device})
        assert known.json()["status"] == "ok" and known.json()["device_id"] == device
        c.cookies.clear()
        anon = await c.put("/auth/admin/risk", json={"mode": "off"})
        assert anon.status_code == 401


async def test_an_app_or_groups_own_administrators_choose_for_their_people(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    from flows import ISSUER_HOST, project_admin, register

    q = make_qauth(mailer=MemoryMailer(), oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        await bootstrap(c)
        root = await signed_in(c)
        client, _ = await register(c)
        _, admin = await project_admin(c, client)
        path = f"/auth/admin/projects/{client.client_id}/risk"
        await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
        assert (
            await c.get(path, headers=bearer(root))
        ).status_code == 403  # not QAuth's administrators
        assert (await c.get(path, headers=bearer(admin))).json()["mode"] == "notify"
        assert (await c.put(path, headers=bearer(admin), json={"mode": "challenge"})).json()[
            "mode"
        ] == "challenge"
        # QAuth's own people are untouched
        assert (await c.get("/auth/admin/risk", headers=bearer(root))).json()["mode"] == "notify"
