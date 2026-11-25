# SPDX-License-Identifier: Apache-2.0
"""A passkey signs a person in by itself: no password, no second step, no email typed first."""

import httpx
import pytest
from sqlalchemy import select
from test_passkeys import add_key
from test_passkeys import signed_in as service_signed_in

from http_helpers import PW, Factory, bearer, bootstrap, build, signed_in
from qauth import RequestContext
from qauth.email import MemoryMailer
from qauth.errors import AuthError, InvalidCredentials
from qauth.models import AuditLog, AuthSession, WebAuthnCredential
from virtual_authenticator import VirtualAuthenticator

HOME = RequestContext(ip="198.51.100.1")


@pytest.fixture
def qk(make_qauth):  # type: ignore[no-untyped-def]
    return make_qauth(public_url="https://app.example.com", mailer=MemoryMailer())


async def add_passkey(q, s, principal, device=None, name="Laptop"):  # type: ignore[no-untyped-def]
    device = device or VirtualAuthenticator(verified=True)
    options, state = await q.passkeys.registration_options(s, principal, passkey=True)
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    await q.passkeys.register(
        s, principal, state=state, credential=device.create(options), name=name, passkey=True
    )
    return device


async def sign_in(q, s, device, realm_id=None, **kw):  # type: ignore[no-untyped-def]
    args = {} if realm_id is None else {"realm_id": realm_id}
    options, state = await q.passkeys.login_options(s, **args)
    assert "allowCredentials" not in options or not options["allowCredentials"]  # names nobody
    return await q.sessions.passkey_login(
        s,
        state=kw.get("state", state),
        credential=kw.get("credential") or device.get(options, discoverable=True),
        ctx=HOME,
        **args,
    )


async def test_a_passkey_signs_in_alone_with_two_factors_worth_of_proof(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal, _ = await service_signed_in(qk, s)
        device = await add_passkey(qk, s, principal)
        row = (await s.execute(select(WebAuthnCredential))).scalar_one()
        assert row.passkey is True
        done = await sign_in(qk, s, device)
        assert done.status == "ok" and done.tokens is not None
        me = await qk.sessions.authenticate(s, done.tokens.access_token)
        assert me.user_id == user.id and me.aal == 2  # one device check counts as two factors
        made = (
            await s.execute(
                select(AuthSession).where(
                    AuthSession.user_id == user.id, AuthSession.auth_method == "passkey"
                )
            )
        ).scalar_one()
        assert made.aal == 2
        logged = [
            r.details
            for r in (
                await s.execute(select(AuditLog).where(AuditLog.event == "auth.sign_in"))
            ).scalars()
        ]
        assert {"method": "passkey"} in logged


async def test_a_plain_security_key_and_an_unverified_key_never_sign_in_alone(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s)
        plain, _ = await add_key(qk, s, principal)  # made as a second factor only
        plain.user_handle = (await s.execute(select(WebAuthnCredential))).scalar_one().user_id.bytes
        with pytest.raises(InvalidCredentials):
            await sign_in(qk, s, plain)
        # a passkey whose holder was not verified at registration is refused outright
        careless = VirtualAuthenticator(verified=False)
        options, state = await qk.passkeys.registration_options(s, principal, passkey=True)
        with pytest.raises(AuthError) as err:
            await qk.passkeys.register(
                s,
                principal,
                state=state,
                credential=careless.create(options),
                name="x",
                passkey=True,
            )
        assert err.value.code == "invalid_security_key"
        # and a plain registration cannot be claimed to be a passkey
        options, state = await qk.passkeys.registration_options(s, principal)
        with pytest.raises(Exception):  # noqa: B017  (the state says "plain")
            await qk.passkeys.register(
                s,
                principal,
                state=state,
                credential=VirtualAuthenticator(verified=True).create(options),
                name="y",
                passkey=True,
            )


async def test_every_bad_attempt_is_refused_the_same_way(qk, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal, _ = await service_signed_in(qk, s)
        device = await add_passkey(qk, s, principal)
        stranger = VirtualAuthenticator(verified=True)
        stranger.credential_id = device.credential_id  # same id, other key
        attempts = {
            "another device": lambda o: stranger.get(o, discoverable=True),
            "another person": lambda o: device.get(
                o, discoverable=True, user_handle=b"someone-else"
            ),
            "another site": lambda o: device.get(
                o, discoverable=True, origin="https://evil.example.com"
            ),
            "no person named": lambda o: device.get(o),
        }
        for make in attempts.values():
            options, state = await qk.passkeys.login_options(s)
            with pytest.raises(InvalidCredentials):
                await qk.sessions.passkey_login(s, state=state, credential=make(options), ctx=HOME)
        options, state = await qk.passkeys.login_options(s)
        _, other = await qk.passkeys.login_options(s)
        good = device.get(options, discoverable=True)
        with pytest.raises(InvalidCredentials):  # a challenge from another request
            await qk.sessions.passkey_login(s, state=other, credential=good, ctx=HOME)
        ok = await qk.sessions.passkey_login(s, state=state, credential=good, ctx=HOME)
        assert ok.tokens is not None
        with pytest.raises(InvalidCredentials):  # and it answers once
            await qk.sessions.passkey_login(s, state=state, credential=good, ctx=HOME)
        # a disabled account is refused like any other failure
        await qk.accounts.disable_user(s, user.id)
        with pytest.raises(InvalidCredentials):
            await sign_in(qk, s, device)
        reasons = [
            r.details.get("reason")
            for r in (
                await s.execute(select(AuditLog).where(AuditLog.event == "auth.sign_in_failed"))
            ).scalars()
        ]
        assert "bad_passkey" in reasons and "disabled" in reasons


async def test_a_pools_passkey_signs_in_to_that_pool_only(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(
        public_url="https://app.example.com", oidc_provider_enabled=True, mailer=MemoryMailer()
    )
    async with session_factory() as s:
        realm = (await q.realms.create_group(s, "Suite")).id
        user = await q.accounts.create_user(
            s,
            email="ann@example.com",
            password=PW,
            must_change_password=False,
            send_verification=False,
            realm_id=realm,
        )
        login = await q.sessions.login(
            s, email="ann@example.com", password=PW, ctx=HOME, realm_id=realm
        )
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        await q.stepup.perform(s, principal, password=PW)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        device = await add_passkey(q, s, principal)
        with pytest.raises(InvalidCredentials):  # QAuth's own sign-in does not know this person
            await sign_in(q, s, device)
        done = await sign_in(q, s, device, realm_id=realm)
        assert (await q.sessions.authenticate(s, done.tokens.access_token)).user_id == user.id


async def test_the_http_flow_and_the_config_flag(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(public_url="https://app.example.com")
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as web:
        web.q = q  # type: ignore[attr-defined]
        assert (await web.get("/auth/config")).json()["passkeys"] is True
        await bootstrap(web)
        token = await signed_in(web)
        assert (
            await web.post("/auth/step-up", headers=bearer(token), json={"password": PW})
        ).status_code == 200
        device = VirtualAuthenticator(verified=True)
        opts = await web.post(
            "/auth/webauthn/register-options", params={"passkey": "true"}, headers=bearer(token)
        )
        assert opts.status_code == 200, opts.text
        reg = await web.post(
            "/auth/webauthn/register",
            headers=bearer(token),
            json={
                "state": opts.json()["state"],
                "credential": device.create(opts.json()["options"]),
                "name": "Phone",
                "passkey": True,
            },
        )
        assert reg.status_code == 201, reg.text
        assert (await web.get("/auth/webauthn", headers=bearer(token))).json()[0]["passkey"] is True
        # now a browser with no cookies and no email typed
        web.cookies.clear()
        start = await web.post("/auth/passkey/options", json={})
        assert start.status_code == 200
        body = start.json()
        done = await web.post(
            "/auth/passkey/login",
            json={
                "state": body["state"],
                "credential": device.get(body["options"], discoverable=True),
            },
        )
        assert done.status_code == 200, done.text
        assert done.json()["access_token"]
        again = await web.post(
            "/auth/passkey/login",
            json={
                "state": body["state"],
                "credential": device.get(body["options"], discoverable=True),
            },
        )
        assert again.status_code == 401
