# SPDX-License-Identifier: Apache-2.0
"""Per-project choices: two-step verification, single sign-on and email follow the instance
setting unless a project decides otherwise."""

from typing import ClassVar

import httpx
import pytest
from sqlalchemy import select

from flows import (
    ISSUER_HOST,
    REDIRECT,
    authorize_params,
    code_at,
    location,
    project_admin,
    register,
    sign_in_here,
)
from http_helpers import PW, Factory, bearer, bootstrap, build, csrf, signed_in
from qauth.errors import AuthError
from qauth.models import (
    INSTANCE_REALM_ID,
    AuditLog,
    AuthSession,
    InstanceSetting,
    OutboxMessage,
    SsoProvider,
    User,
)


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


async def authorize(idp, client, **kw):  # type: ignore[no-untyped-def]
    r = await idp.get("/auth/oidc/authorize", params=authorize_params(client.client_id, **kw))
    assert r.status_code == 302, r.text
    return location(r)


async def update(idp, client, **kw):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        return await idp.q.projects.update(s, client.client_id, **kw)


async def set_defaults(idp, mfa):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        await idp.q.projects.set_defaults(s, mfa=mfa)


async def user_row(idp, email="ann@example.com"):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        return (await s.execute(select(User).where(User.email == email))).scalar_one()


# ---- two-step verification ----


async def test_new_apps_start_from_the_defaults_as_copies(idp) -> None:  # type: ignore[no-untyped-def]
    client, _ = await register(idp)  # made while the default is "not required": it starts like that
    await sign_in_here(idp)
    # nothing is forced by default: a person without two-step gets in
    assert (await authorize(idp, client))[0].endswith("/callback")
    # the default now asks for it: apps that exist are not changed, new ones start with it
    await set_defaults(idp, "required")
    assert (await authorize(idp, client))[0].endswith("/callback")
    solo, _ = await register(idp, name="Solo", realm_id=None)  # an app with its own people
    from qauth.models import Realm

    async with idp.factory() as s:
        view = await idp.q.projects.view(s, solo.client_id)
        assert view["mfa"] == "required" and view["mfa_required"] is True
        assert (await idp.q.projects.view(s, client.client_id))["mfa_required"] is False
        # a group made now copies it too; one that joins an existing group follows that group
        group = await idp.q.realms.create_group(s, "New suite")
        newcomer, _ = await idp.q.oidc.create_client(
            s, name="In", redirect_uris=[REDIRECT], realm_id=group.id
        )
        assert (await idp.q.projects.view(s, newcomer.client_id))["mfa_required"] is True
        assert await s.get(Realm, group.id) is not None
    # and the app can still choose for itself (here, the group of the first app) at any time
    await update(idp, client, mfa="required")
    url, query = await authorize(idp, client)
    assert url.endswith(f"/p/{client.client_id}/two-step") and query["notice"] == "app_mfa"
    assert query["next"].startswith("/auth/oidc/authorize?")  # and they come back afterwards
    other, _ = await register(idp, name="Wiki")  # the choice belongs to the group
    assert (await authorize(idp, other))[0].endswith(f"/p/{other.client_id}/two-step")
    await update(idp, client, mfa="off")
    assert (await authorize(idp, client))[0].endswith("/callback")
    assert (await authorize(idp, other))[0].endswith("/callback")


async def test_only_apps_with_their_own_people_have_choices_of_their_own(idp) -> None:  # type: ignore[no-untyped-def]
    one, _ = await register(idp, name="One", realm_id=None)
    two, _ = await register(idp, name="Two", realm_id=None)
    a, _ = await register(idp, name="A")  # these two share a group
    b, _ = await register(idp, name="B")
    async with idp.factory() as s:
        await idp.q.projects.update(s, one.client_id, mfa="required", access="everyone")
        await idp.q.projects.update(s, a.client_id, mfa="required", access="everyone")
        views = {c.client_id: await idp.q.projects.view(s, c.client_id) for c in (one, two, a, b)}
    assert [views[c.client_id]["mfa"] for c in (one, two)] == [
        "required",
        "off",
    ]  # "off" is the default it was copied from
    assert views[one.client_id]["policy_scope"] == views[two.client_id]["policy_scope"] == "app"
    # a group has one set of choices: B has them without having been touched
    assert views[a.client_id]["policy_scope"] == views[b.client_id]["policy_scope"] == "group"
    assert views[b.client_id]["mfa"] == "required" and views[b.client_id]["access"] == "everyone"


async def test_a_project_can_demand_two_step_when_the_instance_does_not(idp) -> None:  # type: ignore[no-untyped-def]
    client, _ = await register(idp)
    await sign_in_here(idp)
    await update(idp, client, mfa="required")
    url, query = await authorize(idp, client)
    # the person's authenticator for a project is set up inside that project
    assert url.endswith(f"/p/{client.client_id}/two-step") and query["notice"] == "app_mfa"
    # prompt=none cannot send them anywhere: the project is told no
    _, denied = await authorize(idp, client, prompt="none")
    assert (
        denied["error"] == "interaction_required"
        and denied["error_description"] == "two_step_required"
    )
    # they set up an authenticator for this project; that session has now passed its second step
    access = await token_for(idp)
    secret = await enroll_project(idp, access, client.client_id)
    assert (await authorize(idp, client))[0].endswith("/callback")
    # a new sign-in has not passed it yet, even though the account has an authenticator
    idp.cookies.clear()
    await idp.post(
        "/auth/login",
        json={"email": "ann@example.com", "password": PW, "client_id": client.client_id},
    )
    url, query = await authorize(idp, client)
    assert query["notice"] == "app_aal"
    # prompt=none cannot send them to the second step either: interaction_required, not a code
    _, denied = await authorize(idp, client, prompt="none")
    assert (
        denied["error"] == "interaction_required" and denied["error_description"] == "aal2_required"
    )
    idp.q.clock.advance(seconds=60)
    access = await token_for(idp)
    r = await idp.post(
        f"/auth/projects/{client.client_id}/mfa/verify",
        headers=bearer(access),
        json={"code": code_at(secret, idp.q.clock)},
    )
    assert r.status_code == 204
    assert (await authorize(idp, client))[0].endswith("/callback")


async def token_for(idp):  # type: ignore[no-untyped-def]
    return (await idp.post("/auth/refresh", headers=csrf(idp))).json()["access_token"]


async def enroll_project(idp, access, client_id):  # type: ignore[no-untyped-def]
    await idp.post("/auth/step-up", headers=bearer(access), json={"password": PW})  # SEC-114
    r = await idp.post(f"/auth/projects/{client_id}/mfa/enroll", headers=bearer(access))
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = await idp.post(
        f"/auth/projects/{client_id}/mfa/confirm",
        headers=bearer(access),
        json={"code": code_at(secret, idp.q.clock)},
    )
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 8, r.text
    return secret


# ---- single sign-on ----


async def add_providers(idp, *slugs, realm_id=INSTANCE_REALM_ID):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        for slug in slugs:
            s.add(
                SsoProvider(
                    realm_id=realm_id,
                    slug=slug,
                    label=slug.title(),
                    issuer=f"https://{slug}.example.com",
                    client_id="x",
                    client_secret_enc="x",
                    enabled=True,
                    created_at=idp.q.clock(),
                )
            )
        await s.commit()


async def via(idp, method):  # type: ignore[no-untyped-def]
    """Pretend the current session was started by this sign-in method."""
    async with idp.factory() as s:
        for sess in (await s.execute(select(AuthSession))).scalars():
            sess.auth_method = method
        await s.commit()


async def test_a_project_chooses_which_single_sign_on_providers_it_takes(idp) -> None:  # type: ignore[no-untyped-def]
    client, _ = await register(idp, realm_id=None)  # its own people: it chooses for itself
    idp.group_realm = client.realm_id
    await add_providers(idp, "google", "okta", realm_id=client.realm_id)
    await sign_in_here(idp)
    await via(idp, "sso:okta")
    assert (await authorize(idp, client))[0].endswith("/callback")  # inherit: everything on
    await update(idp, client, sso_mode="selected", sso_providers=["google"])
    _, query = await authorize(idp, client)
    assert (
        query["error"] == "access_denied"
        and query["error_description"] == "sign_in_method_not_allowed"
    )
    await update(idp, client, sso_providers=["google", "okta"])
    assert (await authorize(idp, client))[0].endswith("/callback")
    await update(idp, client, sso_mode="none")
    assert (await authorize(idp, client))[1]["error"] == "access_denied"
    await via(idp, "password")  # a password sign-in is not an SSO sign-in: still fine
    assert (await authorize(idp, client))[0].endswith("/callback")


async def test_the_sign_in_page_of_an_app_offers_its_own_pools_providers_only(idp) -> None:  # type: ignore[no-untyped-def]
    """A provider signs people in to one pool: an app's page lists its pool's providers (as its
    settings allow), never QAuth's own, and QAuth's page never lists an app's."""
    client, _ = await register(idp, realm_id=None)
    await add_providers(idp, "google", "okta")  # QAuth's own pool
    await add_providers(idp, "acme", "other", realm_id=client.realm_id)

    async def shown(**params):  # type: ignore[no-untyped-def]
        body = (await idp.get("/auth/config", params=params)).json()
        return sorted(p["slug"] for p in body["sso_providers"]), body["project"]

    assert await shown() == (["google", "okta"], None)  # QAuth's own sign-in page
    assert await shown(client_id=client.client_id) == (["acme", "other"], "Shop")
    await update(idp, client, sso_mode="selected", sso_providers=["acme"])
    assert await shown(client_id=client.client_id) == (["acme"], "Shop")
    await update(idp, client, sso_mode="none")
    assert await shown(client_id=client.client_id) == ([], "Shop")
    assert await shown(client_id="c_unknown") == (["google", "okta"], None)


# ---- email ----


class FakeSmtp:
    sent: ClassVar[list[tuple[str, str]]] = []  # (sender, recipient)

    def __init__(self, host, port, sender, **kw):  # type: ignore[no-untyped-def]
        self.sender = sender

    async def send(self, mail):  # type: ignore[no-untyped-def]
        FakeSmtp.sent.append((self.sender, mail.to))


@pytest.fixture
def smtp(monkeypatch):  # type: ignore[no-untyped-def]
    FakeSmtp.sent = []
    monkeypatch.setattr("qauth.email.SmtpMailer", FakeSmtp)
    return FakeSmtp


async def invite(idp, client, email):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        inv, _ = await idp.q.invitations.create(
            s, email=email, send_email=True, project=client.client_id if client else None
        )
        return inv


async def outbox(idp):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        return list((await s.execute(select(OutboxMessage))).scalars())


async def test_invitations_for_a_project_follow_that_projects_email_choice(idp, smtp) -> None:  # type: ignore[no-untyped-def]
    client, _ = await register(idp)
    # the instance has email (an injected mailer), the project has chosen nothing: it is sent
    idp.q.mailer = type("M", (), {"sent": [], "send": lambda self, m: _record(self.sent, m)})()
    assert (await invite(idp, client, "a@example.com")).emailed is True
    assert [m.project for m in await outbox(idp)] == [client.client_id]
    # the project turns email off: nothing is queued and the link is only shown
    await update(idp, client, email="off")
    assert (await invite(idp, client, "b@example.com")).emailed is False
    assert len(await outbox(idp)) == 1
    # mail without a project is not affected by that choice
    assert (await invite(idp, None, "c@example.com")).emailed is True


async def _record(sent, mail):  # type: ignore[no-untyped-def]
    sent.append(mail.to)


async def test_a_project_can_use_its_own_smtp_but_only_after_a_real_test(idp, smtp) -> None:  # type: ignore[no-untyped-def]
    client, _ = await register(idp)
    with pytest.raises(AuthError) as err:
        await update(idp, client, email="own")  # nothing configured or tested yet
    assert err.value.code == "smtp_not_tested"
    async with idp.factory() as s:
        key = await idp.q.projects.email_key(
            s, client.client_id
        )  # the group's, as the app is in one
        await idp.q.email.configure(
            s, host="smtp.shop.example", port=587, sender="no-reply@shop.example", key=key
        )
        assert not await idp.q.email.enabled_own(s, client.client_id)  # saved, not yet working
        await idp.q.email.send_test(s, "me@example.com", key=key)
        assert await idp.q.email.enabled_own(s, client.client_id)
    smtp.sent.clear()
    await update(idp, client, email="own")
    # an instance mailer exists too, but this project's mail leaves through its own server
    idp.q.mailer = type("M", (), {"sent": [], "send": lambda self, m: _record(self.sent, m)})()
    inv = await invite(idp, client, "d@example.com")
    assert inv.emailed
    async with idp.factory() as s:
        assert await idp.q.email.process(s) == (1, 0)
    assert smtp.sent == [("no-reply@shop.example", "d@example.com")]
    assert idp.q.mailer.sent == []  # not through the instance's mailer


async def test_an_invitation_for_an_unknown_project_is_refused(idp) -> None:  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        with pytest.raises(AuthError) as err:
            await idp.q.invitations.create(s, email="a@example.com", project="c_nope")
    assert err.value.code == "unknown_project"


# ---- the admin interface ----


async def test_project_choices_over_http(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    admin = await signed_in(idp)
    client, _ = await register(idp)
    path = f"/auth/admin/projects/{client.client_id}"
    got = await idp.get(path, headers=bearer(admin))
    assert got.status_code == 200
    body = got.json()
    assert (
        body["mfa"] == "off" and body["mfa_required"] is False and body["email"] == "inherit"
    )  # two-step: the default, copied
    assert body["sso"] == {"mode": "inherit", "providers": []}
    # changing it needs a fresh confirmation, like the other settings
    r = await idp.patch(path, headers=bearer(admin), json={"mfa": "required"})
    assert r.json()["error"]["code"] == "step_up_required"
    await idp.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    r = await idp.patch(path, headers=bearer(admin), json={"mfa": "required"})
    assert r.status_code == 200 and r.json()["mfa_required"] is True
    bad = await idp.patch(
        path, headers=bearer(admin), json={"sso": {"mode": "selected", "providers": []}}
    )
    assert bad.status_code == 422  # "selected" with nothing selected would lock everyone out
    assert (await idp.patch(path, headers=bearer(admin), json={"mfa": "maybe"})).status_code == 422
    assert (await idp.get("/auth/admin/projects/c_nope", headers=bearer(admin))).status_code == 404
    # instance default
    d = await idp.put("/auth/admin/app-defaults", headers=bearer(admin), json={"mfa": "required"})
    assert d.json() == {"mfa": "required"}
    assert (await idp.get("/auth/admin/app-defaults", headers=bearer(admin))).json() == {
        "mfa": "required"
    }
    async with idp.factory() as s:
        events = (await s.execute(select(AuditLog.event))).scalars().all()
    assert events.count("project.policy_changed") >= 2


async def test_deleting_a_project_takes_its_own_smtp_settings_with_it(idp) -> None:  # type: ignore[no-untyped-def]
    from qauth.email import project_key

    client, _ = await register(idp)
    key = project_key(client.client_id)
    async with idp.factory() as s:
        await idp.q.email.configure(s, host="h.example", port=25, sender="a@h.example", key=key)
        await idp.q.oidc.delete_client(s, client.client_id)
        assert await s.get(InstanceSetting, key) is None


async def test_deleting_a_project_revokes_its_open_invitations(idp) -> None:  # type: ignore[no-untyped-def]
    from datetime import timedelta

    from qauth.models import Invitation

    client, _ = await register(idp)
    async with idp.factory() as s:
        inv = Invitation(
            token_hash="h" * 64,
            project=client.client_id,
            expires_at=idp.q.clock() + timedelta(days=1),
            created_at=idp.q.clock(),
        )
        s.add(inv)
        await s.commit()
        await idp.q.oidc.delete_client(s, client.client_id)
        await s.refresh(inv)
        assert inv.revoked_at is not None


async def test_only_administrators_with_the_settings_permission_may_read_or_change(idp) -> None:  # type: ignore[no-untyped-def]
    from http_helpers import make_user

    await bootstrap(idp)
    await make_user(idp, "plain@example.com", must_change_password=False)
    plain = await signed_in(idp, "plain@example.com")
    client, _ = await register(idp)
    for method, path, body in (
        ("get", f"/auth/admin/projects/{client.client_id}", None),
        ("patch", f"/auth/admin/projects/{client.client_id}", {"mfa": "off"}),
        ("get", "/auth/admin/app-defaults", None),
        ("put", "/auth/admin/app-defaults", {"mfa": "off"}),
        (
            "put",
            f"/auth/admin/projects/{client.client_id}/email",
            {"host": "h", "port": 25, "sender": "a@h"},
        ),
    ):
        r = await getattr(idp, method)(
            path, headers=bearer(plain), **({"json": body} if body else {})
        )
        assert r.status_code == 403, (method, path)


async def test_project_activity_includes_administrator_changes_in_the_project(idp) -> None:  # type: ignore[no-untyped-def]
    from qauth.audit import Events

    client, _ = await register(idp)
    user = await sign_in_here(idp)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, client.client_id, user.id)
        await idp.q.projects.add_member(s, client.client_id, user.id, administrator=True)
        await idp.q.projects.add_member(s, client.client_id, user.id, administrator=False)
        rows = await idp.q.audit.query(s, project=client.client_id)
    changes = [r.details for r in rows if r.event == Events.PROJECT_MEMBER]
    assert [(d["action"], d["administrator"]) for d in changes] == [
        ("updated", False),
        ("updated", True),
        ("added", False),
    ]


async def test_project_invitations_are_capped_and_stay_in_their_project(idp) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    root = await signed_in(idp)
    client, _ = await register(idp)
    _, admin = await project_admin(idp, client)
    path = f"/auth/admin/projects/{client.client_id}/invitations"
    await idp.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    # QAuth's own administrators cannot see or make invitations for an app's people
    assert (await idp.get(path, headers=bearer(root))).status_code == 403
    assert (await idp.post(path, headers=bearer(root), json={})).status_code == 403
    assert (await idp.post(path, headers=bearer(admin), json={"max_uses": 51})).status_code == 422
    made = await idp.post(path, headers=bearer(admin), json={"max_uses": 50})
    assert made.status_code == 201
    # an instance invitation that merely carries the project's tag is not the project's to see
    async with idp.factory() as s:
        await idp.q.invitations.create(s, project=client.client_id)
    listed = await idp.get(path, headers=bearer(admin))
    assert [i["id"] for i in listed.json()] == [made.json()["id"]]
    # SEC-108: QAuth's own page neither lists nor revokes an app's invitation
    assert made.json()["id"] not in [
        i["id"] for i in (await idp.get("/auth/invitations", headers=bearer(root))).json()
    ]
    gone = await idp.delete(f"/auth/invitations/{made.json()['id']}", headers=bearer(root))
    assert gone.status_code == 404
    # closing sign-up on the instance is about QAuth's own people, not an app's
    async with idp.factory() as s:
        await idp.q.signup.update(s, mode="closed")
    assert (await idp.post(path, headers=bearer(admin), json={})).status_code == 201


async def test_a_project_introspects_only_its_own_people_and_gets_no_roles(idp) -> None:  # type: ignore[no-untyped-def]
    import base64

    from qauth import Scope

    client, secret = await register(idp)
    other, other_secret = await register(idp, name="Wiki")
    user = await sign_in_here(idp)
    access = await token_for(idp)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, client.client_id, user.id)
        from qauth.errors import NotFound

        with pytest.raises(NotFound):  # instance roles are not handed to a pool's people
            await idp.q.rbac.assign(s, user.id, "viewer", Scope("workspace", "w1"))

    def basic(cid, sec):  # type: ignore[no-untyped-def]
        return {"Authorization": "Basic " + base64.b64encode(f"{cid}:{sec}".encode()).decode()}

    async def ask(headers):  # type: ignore[no-untyped-def]
        return await idp.post("/auth/introspect", headers=headers, json={"token": access})

    mine = await ask(basic(client.client_id, secret))
    assert mine.status_code == 200 and mine.json()["active"] is True
    assert "roles" not in mine.json()  # an app keeps its own roles
    # another project (the person is not a member there) learns nothing, and a secret of one
    # project does not open another
    assert (await ask(basic(other.client_id, secret))).status_code == 401
    assert (await ask(basic(other.client_id, other_secret))).json() == {"active": False}
    assert (await ask({"Authorization": "Bearer " + secret})).status_code == 404  # no global secret


async def test_a_project_is_not_told_about_unbound_api_tokens_of_its_people(idp) -> None:  # type: ignore[no-untyped-def]
    """SEC-334: only tokens issued to the project (bound to it) answer, never an owner's own API token."""
    import base64

    from qauth import Scope

    client, secret = await register(idp)
    user = await sign_in_here(idp)
    access = await token_for(idp)
    async with idp.factory() as s:
        await idp.q.projects.add_member(s, client.client_id, user.id)
        principal = await idp.q.authenticate(s, access)
        _, loose = await idp.q.api_tokens.create(s, principal, name="loose", scopes=["*"])
        _, bound = await idp.q.api_tokens.create(
            s, principal, name="bound", scopes=["*"], bound_scope=Scope("project", client.client_id)
        )
    auth = {
        "Authorization": "Basic "
        + base64.b64encode(f"{client.client_id}:{secret}".encode()).decode()
    }

    async def ask(value):  # type: ignore[no-untyped-def]
        return (await idp.post("/auth/introspect", headers=auth, json={"token": value})).json()

    assert (await ask(access))["active"] is True  # the person's own session still answers
    assert await ask(loose) == {"active": False}
    assert (await ask(bound))["active"] is True
