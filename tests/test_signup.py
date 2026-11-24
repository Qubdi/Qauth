# SPDX-License-Identifier: Apache-2.0
"""Who may create an account is an administrator's runtime choice, not only a deploy setting."""

import httpx
import pytest
from sqlalchemy import select

from http_helpers import PW, Factory, bearer, bootstrap, build, make_user, signed_in
from qauth.models import AuditLog, RoleAssignment, User


@pytest.fixture
async def c(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth()
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


async def admin_sets(c, admin, **body):  # type: ignore[no-untyped-def]
    await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    return await c.put("/auth/admin/signup", headers=bearer(admin), json=body)


def join(email="new@example.com", password="A-long-unusual-passphrase-42!", **kw):  # type: ignore[no-untyped-def]
    return {"email": email, "password": password, "display_name": "New", **kw}


async def test_invitations_are_still_the_default(c) -> None:  # type: ignore[no-untyped-def]
    assert (await c.get("/auth/config")).json()["signup_mode"] == "invite_only"
    r = await c.post("/auth/register", json=join())
    assert r.status_code == 403 and r.json()["error"]["code"] == "signup_disabled"


async def test_an_admin_opens_sign_up_and_closes_it_again(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    admin = await signed_in(c)
    c.q.registry.set_role("viewer", ["qplan.issue.create"])
    r = await admin_sets(c, admin, mode="open", role="viewer")
    assert r.status_code == 200 and r.json()["mode"] == "open" and r.json()["role"] == "viewer"
    assert (await c.get("/auth/config")).json()["signup_mode"] == "open"

    made = await c.post("/auth/register", json=join())
    assert made.status_code == 201, made.text
    async with c.factory() as s:
        user = (await s.execute(select(User).where(User.email == "new@example.com"))).scalar_one()
        roles = (await s.execute(select(RoleAssignment.role))).scalars().all()
    assert user.self_registered and not user.is_admin and "viewer" in roles
    assert (
        await c.post(
            "/auth/login", json={"email": "new@example.com", "password": join()["password"]}
        )
    ).status_code == 200

    # the same address, a weak password
    assert (await c.post("/auth/register", json=join())).status_code == 409
    weak = await c.post("/auth/register", json=join("b@example.com", "password"))
    assert weak.status_code == 422

    await admin_sets(c, admin, mode="closed")
    assert (await c.post("/auth/register", json=join("c@example.com"))).status_code == 403
    async with c.factory() as s:
        events = (await s.execute(select(AuditLog.event))).scalars().all()
    assert events.count("signup.settings_changed") == 2


async def test_open_sign_up_can_be_limited_to_some_email_domains(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    admin = await signed_in(c)
    await admin_sets(c, admin, mode="open", domains=["@Corp.example", "partner.example"])
    assert (await c.post("/auth/register", json=join("a@gmail.com"))).json()["error"][
        "code"
    ] == "email_domain_not_allowed"
    assert (await c.post("/auth/register", json=join("a@corp.example"))).status_code == 201
    bad = await admin_sets(c, admin, mode="open", domains=["not a domain"])
    assert bad.status_code == 422


async def test_new_people_can_never_be_given_an_administration_role(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    admin = await signed_in(c)
    admin_roles = [
        r
        for r in c.q.registry.roles()
        if any(p.startswith("qauth.") or p == "*" for p in c.q.registry.role_patterns(r))
    ]
    assert admin_roles
    for role in (*admin_roles, "no_such_role"):
        r = await admin_sets(c, admin, mode="open", role=role)
        assert r.status_code == 422, role


async def test_a_role_widened_after_it_was_chosen_does_not_reach_new_people(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    admin = await signed_in(c)
    c.q.registry.set_role("viewer", ["qplan.issue.create"])
    assert (await admin_sets(c, admin, mode="open", role="viewer")).status_code == 200
    c.q.registry.set_role("viewer", ["qplan.issue.create", "qauth.user.manage"])  # redefined later
    assert (await c.post("/auth/register", json=join())).status_code == 201
    async with c.factory() as s:
        assert "viewer" not in (await s.execute(select(RoleAssignment.role))).scalars().all()


async def test_an_invitation_does_not_work_once_sign_up_is_closed(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    admin = await signed_in(c)
    async with c.factory() as s:
        _, token = await c.q.invitations.create(s)
    await admin_sets(c, admin, mode="closed")
    assert (await c.post("/auth/register", json=join(token=token))).status_code == 403
    await admin_sets(c, admin, mode="open")  # open still takes an invitation
    assert (await c.post("/auth/register", json=join(token=token))).status_code == 201


async def test_open_sign_up_can_require_a_verified_email(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    admin = await signed_in(c)
    # nobody could ever verify without email, so this is refused
    r = await admin_sets(c, admin, mode="open", require_verified=True)
    assert r.status_code == 409 and r.json()["error"]["code"] == "email_not_set_up"
    c.q.mailer = type("M", (), {"sent": [], "send": lambda self, m: self.sent.append(m)})()
    assert (await admin_sets(c, admin, mode="open", require_verified=True)).status_code == 200
    await c.post("/auth/register", json=join())
    login = await c.post(
        "/auth/login", json={"email": "new@example.com", "password": join()["password"]}
    )
    assert login.status_code == 403 and login.json()["error"]["code"] == "email_not_verified"
    # people who were invited or created by an admin are not held back by it
    await make_user(c, "invited@example.com", must_change_password=False)
    assert (
        await c.post("/auth/login", json={"email": "invited@example.com", "password": PW})
    ).status_code == 200


async def test_only_settings_managers_can_read_or_change_it(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    await make_user(c, "plain@example.com", must_change_password=False)
    plain = await signed_in(c, "plain@example.com")
    assert (await c.get("/auth/admin/signup", headers=bearer(plain))).status_code == 403
    assert (
        await c.put("/auth/admin/signup", headers=bearer(plain), json={"mode": "open"})
    ).status_code == 403
    assert (await c.get("/auth/admin/signup")).status_code == 401


async def test_with_email_set_up_a_taken_address_gets_the_usual_answer(c) -> None:  # type: ignore[no-untyped-def]
    from qauth.email import MemoryMailer

    await bootstrap(c)
    admin = await signed_in(c)
    await admin_sets(c, admin, mode="open")
    c.q.mailer = MemoryMailer()
    first = await c.post("/auth/register", json=join("dup@example.com"))
    assert first.status_code == 201
    again = await c.post("/auth/register", json=join("dup@example.com", display_name="Other"))
    assert again.status_code == 201  # same answer as for a new address, no email_taken
    assert again.json()["id"] != first.json()["id"]  # a stand-in, nothing was stored
    async with c.factory() as s:
        users = (await s.execute(select(User).where(User.email == "dup@example.com"))).scalars()
        assert len(list(users)) == 1
        from qauth.models import OutboxMessage

        notices = (
            (await s.execute(select(OutboxMessage).where(OutboxMessage.to_address == "dup@example.com")))
            .scalars()
            .all()
        )
    assert any("tried to register" in m.subject for m in notices)
