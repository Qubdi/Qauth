# SPDX-License-Identifier: Apache-2.0
import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from fake_idp import FakeIdp, rsa_key
from http_helpers import PW, Factory
from qauth import Qauth
from qauth.errors import AuthError, Conflict, InvalidCredentials, InvalidToken, NotFound
from qauth.federation.sso import SsoFailed, SsoNotInvited, safe_next
from qauth.models import AuditLog, AuthIdentity, AuthSession, SsoProvider, User

HOME = __import__("qauth").RequestContext(ip="198.51.100.1", user_agent="UA")


@pytest.fixture
def qs(make_qauth, clock):  # type: ignore[no-untyped-def]
    return make_qauth(public_url="https://app.example.com", allow_private_idp=True)


@pytest.fixture
def idp(qs, clock) -> FakeIdp:  # type: ignore[no-untyped-def]
    fake = FakeIdp()
    fake.now = clock().timestamp()
    qs.sso.client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    return fake


async def provider(q: Qauth, s: AsyncSession, **kw):  # type: ignore[no-untyped-def]
    args = {
        "slug": "corp",
        "label": "Company login",
        "issuer": FakeIdp.issuer,
        "client_id": "qauth-client",
        "client_secret": "idp-client-secret",
    }
    return await q.sso.create_provider(s, **{**args, **kw})


async def sign_in(
    q,
    s,
    idp,
    *,
    sub="user-1",
    email="ann@example.com",
    verified=True,
    invite=None,
    next_path=None,
    cookie=None,
    state=None,
    **extra,
):  # type: ignore[no-untyped-def]
    url, state_cookie = await q.sso.begin_login(s, "corp", invite=invite, next_path=next_path)
    code = idp.authorize(url, sub=sub, email=email, verified=verified, **extra)
    got_state = (
        state
        if state is not None
        else dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
    )
    return await q.sso.handle_callback(
        s,
        "corp",
        code=code,
        state=got_state,
        state_cookie=state_cookie if cookie is None else cookie,
        ctx=HOME,
    )


async def failure_reason(s: AsyncSession) -> str:
    row = (
        (
            await s.execute(
                select(AuditLog)
                .where(AuditLog.event == "auth.sso_failed")
                .order_by(AuditLog.id.desc())
            )
        )
        .scalars()
        .first()
    )
    assert row is not None
    return str(row.details["reason"])


# ---- providers ----


async def test_provider_setup_and_validation(qs, make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        p = await provider(qs, s, allowed_domains=[" Example.com ", "", "@example.com."])
        assert (
            p.allowed_domains == ["example.com"] and "idp-client-secret" not in p.client_secret_enc
        )
        assert qs.box.decrypt(p.client_secret_enc) == "idp-client-secret"
        for bad in (
            {"slug": "Bad Slug"},
            {"slug": "x"},
            {"label": " "},
            {"client_id": ""},
            {"client_secret": ""},
            {"scopes": "email profile"},  # must include openid
        ):
            with pytest.raises(AuthError) as err:
                await provider(qs, s, slug="other", **bad) if "slug" not in bad else await provider(
                    qs, s, **bad
                )
            assert err.value.code == "invalid_provider"
        for issuer in (
            "http://idp.example.com",
            "https://user:pw@idp.example.com",
            "https://idp.example.com?x=1",
            "ftp://idp",
        ):
            with pytest.raises(AuthError) as err2:
                await provider(qs, s, slug="other", issuer=issuer)
            assert err2.value.code == "invalid_issuer"
        with pytest.raises(Conflict):
            await provider(qs, s)  # the slug is taken
        assert await qs.sso.public_providers(s) == [{"slug": "corp", "label": "Company login"}]
        await qs.sso.update_provider(
            s, "corp", enabled=False, label="Hidden", client_secret="new-secret"
        )
        assert await qs.sso.public_providers(s) == []
        assert qs.box.decrypt((await s.get(SsoProvider, p.id)).client_secret_enc) == "new-secret"
        await qs.sso.delete_provider(s, "corp")
        with pytest.raises(NotFound):
            await qs.sso.update_provider(s, "corp", label="x")
        strict = make_qauth()  # default: identity providers on private addresses are refused
        with pytest.raises(AuthError) as err3:
            await provider(strict, s, slug="internal", issuer="https://10.0.0.5")
        assert err3.value.code == "webhook_url_not_allowed"


async def test_a_test_button_for_providers(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        info = await qs.sso.test_provider(s, "corp")
        assert info == {
            "issuer": FakeIdp.issuer,
            "keys": 1,
            "redirect_uri": "https://app.example.com/auth/sso/corp/callback",
        }
        await provider(qs, s, slug="broken", issuer="https://nowhere.example.com")
        qs.sso.client_factory = lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(404))
        )
        with pytest.raises(AuthError) as err:
            await qs.sso.test_provider(s, "broken")
        assert err.value.code == "sso_test_failed" and err.value.status == 502


async def test_the_authorization_request_is_built_correctly(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        url, cookie = await qs.sso.begin_login(s, "corp", next_path="/dashboard")
        base, query = url.split("?")
        assert base == "https://idp.example.com/authorize"
        params = dict(p.split("=", 1) for p in query.split("&"))
        assert params["response_type"] == "code" and params["client_id"] == "qauth-client"
        assert params["redirect_uri"].startswith(
            "https%3A%2F%2Fapp.example.com%2Fauth%2Fsso%2Fcorp%2Fcallback"
        )
        assert params["code_challenge_method"] == "S256" and len(params["code_challenge"]) == 43
        assert params["scope"] == "openid+email+profile" and params["state"] and params["nonce"]
        assert "max_age" not in params
        claims = await qs.keys.verify(s, cookie, typ="sso")
        assert (
            claims["st"] == params["state"]
            and claims["nonce"] == params["nonce"]
            and claims["next"] == "/dashboard"
        )
        assert claims["cv"] not in url  # the PKCE verifier never leaves our side
        no_url = QauthLike = None
        assert no_url is QauthLike


async def test_public_url_is_required(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(allow_private_idp=True)
    fake = FakeIdp()
    q.sso.client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    async with session_factory() as s:
        await provider(q, s)
        with pytest.raises(AuthError) as err:
            await q.sso.begin_login(s, "corp")
        assert err.value.code == "public_url_required"


# ---- who can sign in ----


async def test_an_invited_person_signs_in_and_gets_a_passwordless_account(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        p = await provider(qs, s)
        _, invite = await qs.invitations.create(
            s, role="member", scope_type="workspace", scope_id="w1", make_admin=True
        )
        result = await sign_in(qs, s, idp, invite=invite, next_path="/welcome", name="Ann Lee")
        assert result.kind == "login" and result.redirect_to == "/welcome" and result.tokens
        user = (await s.execute(select(User).where(User.email == "ann@example.com"))).scalar_one()
        assert (
            user.password_hash is None
            and user.email_verified is True
            and user.display_name == "Ann Lee"
        )
        assert user.is_admin  # the invitation said so
        identity = (await s.execute(select(AuthIdentity))).scalar_one()
        assert (identity.user_id, identity.provider_id, identity.subject) == (
            user.id,
            p.id,
            "user-1",
        )
        principal = await qs.sessions.authenticate(s, result.tokens.access_token)
        assert principal.email == "ann@example.com"
        assert not principal.restricted  # an SSO admin owes no local MFA: the IdP owns it
        sess = await s.get(AuthSession, principal.session_id)
        assert sess.idp_sid == "idp-session-user-1"
        sign_in_row = (
            await s.execute(select(AuditLog).where(AuditLog.event == "auth.sign_in"))
        ).scalar_one()
        assert sign_in_row.details == {"method": "sso:corp"}
        # an account with no password cannot be signed into with one
        with pytest.raises(InvalidCredentials):
            await qs.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        # and the invitation is spent
        again = await qs.invitations.list(s)
        assert again[0].uses == 1


async def test_a_known_identity_signs_in_again_without_an_invitation(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s)
        first = await sign_in(qs, s, idp, invite=invite)
        second = await sign_in(
            qs, s, idp, email="changed-address@example.com"
        )  # matched by subject, not email
        a = await qs.sessions.authenticate(s, first.tokens.access_token)
        b = await qs.sessions.authenticate(s, second.tokens.access_token)
        assert a.user_id == b.user_id and a.session_id != b.session_id


async def test_an_existing_account_is_linked_by_a_verified_email(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        ann = await qs.accounts.create_user(s, email="ann@example.com", password=PW)
        result = await sign_in(qs, s, idp)
        assert (await qs.sessions.authenticate(s, result.tokens.access_token)).user_id == ann.id
        events = [r.event for r in (await s.execute(select(AuditLog))).scalars()]
        assert "auth.sso_linked" in events
        # the password still works for an account that has one
        assert (
            await qs.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        ).status in ("ok", "mfa_required")


async def test_an_unverified_email_is_never_trusted(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        await qs.accounts.create_user(s, email="ann@example.com", password=PW)
        with pytest.raises(SsoNotInvited):
            await sign_in(qs, s, idp, verified=False)
        with pytest.raises(SsoNotInvited):
            await sign_in(qs, s, idp, email=None)  # no email claim at all
        _, bound = await qs.invitations.create(s, email="new@example.com")
        with pytest.raises(SsoNotInvited):  # a bound invitation needs a verified email
            await sign_in(qs, s, idp, invite=bound, email="new@example.com", verified=False)
        assert await failure_reason(s) == "invitation:invitation_invalid"
        _, open_inv = await qs.invitations.create(s)
        with pytest.raises(SsoNotInvited):  # and so does an invitation not tied to an address
            await sign_in(qs, s, idp, invite=open_inv, email="other@example.com", verified=False)
        assert (await s.execute(select(AuthIdentity))).scalars().all() == []


async def test_linking_by_email_can_be_switched_off(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(
        public_url="https://app.example.com", allow_private_idp=True, sso_link_by_email=False
    )
    fake = FakeIdp()
    fake.now = q.clock().timestamp()
    q.sso.client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    async with session_factory() as s:
        await provider(q, s)
        await q.accounts.create_user(s, email="ann@example.com", password=PW)
        with pytest.raises(SsoNotInvited):
            await sign_in(q, s, fake)


async def test_no_account_and_no_invitation_means_no_account(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        with pytest.raises(SsoNotInvited) as err:
            await sign_in(qs, s, idp, sub="stranger", email="stranger@example.com")
        assert (err.value.code, err.value.status) == ("sso_not_invited", 403)
        assert (await s.execute(select(User))).scalars().all() == []
        assert await failure_reason(s) == "no_account_or_invitation"


async def test_a_bad_or_misdirected_invitation_does_not_create_an_account(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        _, bound = await qs.invitations.create(s, email="intended@example.com")
        for invite in (
            "qi_unknown",
            bound,
        ):  # unknown, and bound to a different email than the IdP's
            with pytest.raises(SsoNotInvited):
                await sign_in(qs, s, idp, invite=invite, email="someone-else@example.com")
        assert (await s.execute(select(User))).scalars().all() == []
        assert (await qs.invitations.list(s))[0].uses == 0  # not burned
        await sign_in(qs, s, idp, invite=bound, email="intended@example.com", sub="intended")


async def test_allowed_domains_limit_links_invitations_and_later_sign_ins(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s, allowed_domains=["example.com"])
        _, invite = await qs.invitations.create(s, max_uses=3)
        with pytest.raises(SsoNotInvited if False else SsoFailed):
            await sign_in(qs, s, idp, invite=invite, email="eve@other.org", sub="eve")
        await qs.accounts.create_user(s, email="bob@other.org", password=PW)
        with pytest.raises(SsoFailed):  # linking is restricted too
            await sign_in(qs, s, idp, email="bob@other.org", sub="bob")
        assert await failure_reason(s) == "domain_not_allowed"
        await sign_in(qs, s, idp, invite=invite, email="ann@example.com", sub="ann")
        await sign_in(qs, s, idp, email="ann@example.com", sub="ann")
        with pytest.raises(SsoFailed):  # a domain list tightened later applies to known identities
            await sign_in(qs, s, idp, email="ann@moved-away.org", sub="ann")
        assert await failure_reason(s) == "domain_not_allowed"


async def test_a_disabled_account_cannot_sign_in_with_sso(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s)
        await sign_in(qs, s, idp, invite=invite)
        user = (await s.execute(select(User))).scalar_one()
        await qs.accounts.create_user(
            s, email="second-admin@example.com", password=PW, is_admin=True
        ) if user.is_admin else None
        await qs.accounts.disable_user(s, user.id)
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp)
        assert await failure_reason(s) == "user_disabled"


async def test_a_disabled_account_is_not_linked_by_email(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        ann = await qs.accounts.create_user(s, email="ann@example.com", password=PW)
        await qs.accounts.disable_user(s, ann.id)
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp)
        assert await failure_reason(s) == "user_disabled"
        assert (await s.execute(select(AuthIdentity))).scalars().all() == []


# ---- everything that must be refused ----


async def test_the_state_must_come_back_to_the_same_browser(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s, max_uses=9)
        url, cookie = await qs.sso.begin_login(s, "corp", invite=invite)
        _, other_cookie = await qs.sso.begin_login(s, "corp", invite=invite)
        code = idp.authorize(url, sub="u", email="ann@example.com")
        state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
        cases = {
            "missing_parameters": {"code": None, "state": state, "state_cookie": cookie},
            "bad_state_cookie": {"code": code, "state": state, "state_cookie": None},
            "state_mismatch": {"code": code, "state": "not-the-state", "state_cookie": cookie},
        }
        for reason, kwargs in cases.items():
            with pytest.raises(SsoFailed) as err:
                await qs.sso.handle_callback(s, "corp", ctx=HOME, **kwargs)  # type: ignore[arg-type]
            assert (err.value.code, err.value.status) == ("sso_failed", 400)
            if reason != "bad_state_cookie":
                assert await failure_reason(s) == reason
        with pytest.raises(SsoFailed):  # a cookie from another login attempt (login CSRF)
            await qs.sso.handle_callback(
                s, "corp", code=code, state=state, state_cookie=other_cookie, ctx=HOME
            )
        assert await failure_reason(s) == "state_mismatch"
        with pytest.raises(SsoFailed):
            await qs.sso.handle_callback(
                s, "corp", code=code, state=state, state_cookie=cookie[:-5] + "AAAAA", ctx=HOME
            )
        wrong_slug = await qs.keys.ring(s)
        forged = qs.keys.issue(
            wrong_slug,
            sub="other-provider",
            typ="sso",
            ttl=600,
            claims={"st": state, "nonce": "n", "cv": "v", "next": "/", "purpose": "login"},
        )
        with pytest.raises(SsoFailed):  # a state cookie minted for another provider
            await qs.sso.handle_callback(
                s, "corp", code=code, state=state, state_cookie=forged, ctx=HOME
            )
        assert (await s.execute(select(User))).scalars().all() == []


async def test_an_expired_state_cookie_is_refused(qs, idp, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s)
        url, cookie = await qs.sso.begin_login(s, "corp", invite=invite)
        code = idp.authorize(url, sub="u", email="ann@example.com")
        clock.advance(minutes=11)
        state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
        with pytest.raises(SsoFailed):
            await qs.sso.handle_callback(
                s, "corp", code=code, state=state, state_cookie=cookie, ctx=HOME
            )


FORGERIES = {
    "wrong audience": (
        lambda i, e: i.make_token(i.id_claims(e, aud="someone-else")),
        "invalid_id_token",
    ),
    "wrong issuer": (
        lambda i, e: i.make_token(i.id_claims(e, iss="https://evil.example.com")),
        "invalid_id_token",
    ),
    "expired": (
        lambda i, e: i.make_token(i.id_claims(e, exp=int(i.now) - 3600, iat=int(i.now) - 7200)),
        "invalid_id_token",
    ),
    "issued in the future": (
        lambda i, e: i.make_token(i.id_claims(e, iat=int(i.now) + 3600, exp=int(i.now) + 7200)),
        "invalid_id_token",
    ),
    "no signature (alg none)": (
        lambda i, e: i.make_token(i.id_claims(e), alg="none"),
        "invalid_id_token",
    ),
    "HMAC with the client secret": (
        lambda i, e: i.make_token(i.id_claims(e), alg="HS256"),
        "invalid_id_token",
    ),
    "signed by another key": (
        lambda i, e: i.make_token(i.id_claims(e), key=rsa_key("attacker")),
        "invalid_id_token",
    ),
    "unknown key id": (
        lambda i, e: i.make_token(i.id_claims(e), kid="ghost"),
        "unknown_signing_key",
    ),
    "no subject": (lambda i, e: i.make_token(i.id_claims(e, sub=None)), "invalid_id_token"),
    "no nonce": (lambda i, e: i.make_token(i.id_claims(e, nonce=None)), "invalid_id_token"),
    "someone else's nonce": (
        lambda i, e: i.make_token(i.id_claims(e, nonce="replayed-from-another-login")),
        "nonce_mismatch",
    ),
    "several audiences, wrong authorized party": (
        lambda i, e: i.make_token(i.id_claims(e, aud=[i.client_id, "other"], azp="other")),
        "invalid_id_token",
    ),
}


@pytest.mark.parametrize("name", list(FORGERIES))
async def test_forged_or_misissued_identity_tokens_are_refused(
    name: str, qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    make, reason = FORGERIES[name]
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s)
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp, invite=invite, make_token=make)
        assert await failure_reason(s) == reason
        assert (await s.execute(select(User))).scalars().all() == []  # nothing was created
        assert (await qs.invitations.list(s))[0].uses == 0


async def test_a_provider_that_only_takes_basic_auth_is_sent_basic_auth(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    idp.basic_auth_only = True
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s, max_uses=5)
        await sign_in(qs, s, idp, invite=invite)  # raises SsoFailed if the exchange is refused


async def test_exchange_problems(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s, max_uses=5)
        idp.fail_token_endpoint = True
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp, invite=invite)
        assert await failure_reason(s) == "token_exchange_failed"
        idp.fail_token_endpoint = False
        # a replayed code: the provider only honors it once
        url, cookie = await qs.sso.begin_login(s, "corp", invite=invite)
        code = idp.authorize(url, sub="u", email="ann@example.com")
        state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
        await qs.sso.handle_callback(
            s, "corp", code=code, state=state, state_cookie=cookie, ctx=HOME
        )
        with pytest.raises(SsoFailed):
            await qs.sso.handle_callback(
                s, "corp", code=code, state=state, state_cookie=cookie, ctx=HOME
            )
        # no id_token in the response
        idp.codes[code2 := idp.authorize(url, sub="v", email="v@example.com")]["make_token"] = (
            lambda i, e: None
        )
        with pytest.raises(SsoFailed):
            await qs.sso.handle_callback(
                s, "corp", code=code2, state=state, state_cookie=cookie, ctx=HOME
            )


async def test_the_identity_providers_key_rotation_is_followed(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s, max_uses=3)
        await sign_in(qs, s, idp, invite=invite, sub="a", email="a@example.com")
        fetches = idp.jwks_fetches
        await sign_in(qs, s, idp, sub="a", email="a@example.com")
        assert idp.jwks_fetches == fetches  # the key set is cached
        idp.rotate_key()  # the provider starts signing with a new key
        with pytest.raises(SsoFailed):  # an unknown key id cannot force a re-read every few seconds
            await sign_in(qs, s, idp, sub="a", email="a@example.com")
        assert idp.jwks_fetches == fetches
        for issuer, (fetched, keys) in list(qs.sso._jwks.items()):
            qs.sso._jwks[issuer] = (fetched - 10, keys)
        await sign_in(
            qs, s, idp, sub="a", email="a@example.com"
        )  # re-reads the key set once, then succeeds
        assert idp.jwks_fetches == fetches + 1


def test_next_paths_cannot_become_open_redirects() -> None:
    assert safe_next("/dashboard?tab=1") == "/dashboard?tab=1"
    for bad in (
        None,
        "",
        "dashboard",
        "//evil.example.com",
        "https://evil.example.com",
        "/\\evil.com",
        "javascript:alert(1)",
        "/ok\nSet-Cookie: x=1",
        "http://x",
    ):
        assert safe_next(bad) == "/", bad
    assert len(safe_next("/" + "a" * 1000)) <= 500


async def test_the_login_next_path_is_sanitized_in_the_flow(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        _, invite = await qs.invitations.create(s)
        result = await sign_in(qs, s, idp, invite=invite, next_path="//evil.example.com/steal")
        assert result.redirect_to == "/"


async def test_testing_a_provider_is_audited(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await provider(qs, s)
        await qs.sso.test_provider(s, "corp", ctx=HOME)
        row = (
            await s.execute(select(AuditLog).where(AuditLog.event == "sso.provider_tested"))
        ).scalar_one()
        assert row.outcome == "success" and row.target_id == "corp" and row.ip == HOME.ip


# ---- signing out at the identity provider ----


async def sso_users(qs, s, idp, n=2):  # type: ignore[no-untyped-def]
    await provider(qs, s)
    _, invite = await qs.invitations.create(s, max_uses=5)
    first = await sign_in(qs, s, idp, invite=invite, sub="u1", email="u1@example.com", sid="sid-a")
    second = await sign_in(qs, s, idp, sub="u1", email="u1@example.com", sid="sid-b")
    return first, second


async def test_backchannel_logout_ends_the_named_session_only(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        first, second = await sso_users(qs, s, idp)
        ended = await qs.sso.backchannel_logout(s, "corp", idp.logout_token(sub="u1", sid="sid-a"))
        assert ended == 1
        with pytest.raises(InvalidToken):
            await qs.sessions.authenticate(s, first.tokens.access_token)
        await qs.sessions.authenticate(s, second.tokens.access_token)  # the other device lives on


async def test_backchannel_logout_only_touches_sessions_of_that_provider(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        first, _ = await sso_users(qs, s, idp)
        row = (
            await s.execute(select(AuthSession).where(AuthSession.idp_sid == "sid-a"))
        ).scalar_one()
        row.auth_method = "sso:other"  # same sid, but another provider's session
        await s.commit()
        ended = await qs.sso.backchannel_logout(s, "corp", idp.logout_token(sub="u1", sid="sid-a"))
        assert ended == 0
        await qs.sessions.authenticate(s, first.tokens.access_token)


async def test_backchannel_logout_by_subject_ends_every_sso_session_but_not_password_ones(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        first, second = await sso_users(qs, s, idp)
        user = (await s.execute(select(User))).scalar_one()
        user.password_hash = qs.hasher.hash(PW)
        await s.commit()
        password_session = (
            await qs.sessions.login(s, email="u1@example.com", password=PW, ctx=HOME)
        ).tokens
        assert await qs.sso.backchannel_logout(s, "corp", idp.logout_token(sub="u1")) == 2
        for t in (first, second):
            with pytest.raises(InvalidToken):
                await qs.sessions.authenticate(s, t.tokens.access_token)
        await qs.sessions.authenticate(s, password_session.access_token)  # not an SSO session


async def test_backchannel_logout_by_subject_also_ends_a_session_without_a_provider_session_id(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SRV-081."""
    async with session_factory() as s:
        first, _second = await sso_users(qs, s, idp)
        row = (
            await s.execute(select(AuthSession).where(AuthSession.idp_sid == "sid-a"))
        ).scalar_one()
        row.idp_sid = None  # the provider sent no sid at sign-in
        await s.commit()
        assert await qs.sso.backchannel_logout(s, "corp", idp.logout_token(sub="u1")) == 2
        with pytest.raises(InvalidToken):
            await qs.sessions.authenticate(s, first.tokens.access_token)


async def test_backchannel_logout_rejects_anything_unproven(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        first, _ = await sso_users(qs, s, idp)
        bad = {
            "wrong audience": idp.logout_token(sub="u1", aud="other"),
            "wrong issuer": idp.logout_token(sub="u1", iss="https://evil.example.com"),
            "no events claim": idp.logout_token(sub="u1", events=None),
            "wrong event": idp.logout_token(sub="u1", events={"http://example/other": {}}),
            "an ID token (has a nonce)": idp.logout_token(sub="u1", nonce="x"),
            "no subject or session": idp.logout_token(),
            "no jti": idp.logout_token(sub="u1", jti=None),
            "older than five minutes": idp.logout_token(sub="u1", iat=int(idp.now) - 1000),
            "unsigned": idp.make_token(
                {
                    "iss": idp.issuer,
                    "aud": idp.client_id,
                    "iat": int(idp.now),
                    "jti": "j",
                    "sub": "u1",
                    "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
                },
                alg="none",
            ),
            "signed by another key": idp.make_token(
                {
                    "iss": idp.issuer,
                    "aud": idp.client_id,
                    "iat": int(idp.now),
                    "jti": "j2",
                    "sub": "u1",
                    "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
                },
                key=rsa_key("attacker"),
            ),
            "garbage": "not.a.jwt",
            "empty": "",
        }
        for name, token in bad.items():
            with pytest.raises(SsoFailed):
                await qs.sso.backchannel_logout(s, "corp", token)
            assert name
        await qs.sessions.authenticate(s, first.tokens.access_token)  # nothing was ended
        with pytest.raises(SsoFailed):
            await qs.sso.backchannel_logout(s, "nope", idp.logout_token(sub="u1"))


async def test_backchannel_logout_cannot_be_replayed_and_unknown_people_are_a_quiet_zero(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await sso_users(qs, s, idp)
        token = idp.logout_token(sub="u1", sid="sid-a", jti="fixed-jti")
        assert await qs.sso.backchannel_logout(s, "corp", token) == 1
        with pytest.raises(SsoFailed):
            await qs.sso.backchannel_logout(s, "corp", token)
        assert await failure_reason(s) == "replayed"
        assert (
            await qs.sso.backchannel_logout(s, "corp", idp.logout_token(sub="nobody")) == 0
        )  # spec: still success


# ---- re-authenticating at the identity provider (step-up for passwordless accounts) ----


async def test_step_up_through_the_identity_provider(
    qs, idp, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        first, _ = await sso_users(qs, s, idp)
        principal = await qs.sessions.authenticate(s, first.tokens.access_token)
        with pytest.raises(AuthError):
            qs.stepup.require(principal)  # nothing yet, and there is no password to re-enter
        url, cookie = await qs.sso.begin_step_up(s, principal, "corp", next_path="/admin")
        assert "max_age=0" in url and "prompt=login" in url  # the provider must ask again
        code = idp.authorize(url, sub="u1", email="u1@example.com")
        state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
        result = await qs.sso.handle_callback(
            s, "corp", code=code, state=state, state_cookie=cookie, ctx=HOME
        )
        assert (result.kind, result.redirect_to, result.tokens) == ("step_up", "/admin", None)
        again = await qs.sessions.authenticate(s, first.tokens.access_token)
        qs.stepup.require(again)  # now fresh


async def test_step_up_only_sends_the_browser_to_the_providers_own_origin(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        first, _ = await sso_users(qs, s, idp)
        principal = await qs.sessions.authenticate(s, first.tokens.access_token)
        qs.sso._discovery.clear()
        real = idp.handler

        def elsewhere(request):  # type: ignore[no-untyped-def]
            answer = real(request)
            if request.url.path == "/.well-known/openid-configuration":
                import json

                doc = json.loads(answer.content)
                doc["authorization_endpoint"] = "https://evil.example.net/authorize"
                return httpx.Response(200, json=doc)
            return answer

        qs.sso.client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(elsewhere))
        with pytest.raises(SsoFailed):
            await qs.sso.begin_step_up(s, principal, "corp")


async def test_step_up_refuses_the_wrong_person_and_stale_logins(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        first, _ = await sso_users(qs, s, idp)
        principal = await qs.sessions.authenticate(s, first.tokens.access_token)
        for sub, reason, extra in (
            ("someone-else", "step_up_wrong_person", {}),
            ("u1", "step_up_not_fresh", {"claims": {"auth_time": int(idp.now) - 3600}}),
        ):
            url, cookie = await qs.sso.begin_step_up(s, principal, "corp")
            code = idp.authorize(url, sub=sub, email="x@example.com", **extra)
            state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
            with pytest.raises(SsoFailed):
                await qs.sso.handle_callback(
                    s, "corp", code=code, state=state, state_cookie=cookie, ctx=HOME
                )
            assert await failure_reason(s) == reason
        qs.stepup.require.__self__  # noqa: B018
        with pytest.raises(AuthError):
            qs.stepup.require(await qs.sessions.authenticate(s, first.tokens.access_token))


async def test_step_up_needs_auth_time_and_marks_the_session_that_began_it(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        first, second = await sso_users(qs, s, idp)
        principal = await qs.sessions.authenticate(s, first.tokens.access_token)
        # a provider that leaves auth_time out cannot prove prompt=login was honoured
        url, cookie = await qs.sso.begin_step_up(s, principal, "corp")
        code = idp.authorize(url, sub="u1", email="u1@example.com", claims={"auth_time": None})
        state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
        with pytest.raises(SsoFailed):
            await qs.sso.handle_callback(
                s, "corp", code=code, state=state, state_cookie=cookie, ctx=HOME
            )
        assert await failure_reason(s) == "step_up_not_fresh"
        # the second device was seen last, yet only the one that asked gets the step-up
        url, cookie = await qs.sso.begin_step_up(s, principal, "corp")
        code = idp.authorize(url, sub="u1", email="u1@example.com")
        state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
        await qs.sso.handle_callback(
            s, "corp", code=code, state=state, state_cookie=cookie, ctx=HOME
        )
        qs.stepup.require(await qs.sessions.authenticate(s, first.tokens.access_token))
        with pytest.raises(AuthError):
            qs.stepup.require(await qs.sessions.authenticate(s, second.tokens.access_token))


async def test_provider_requests_refuse_private_addresses_for_every_url(make_qauth) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(public_url="https://app.example.com")  # allow_private_idp stays off
    for url in ("https://127.0.0.1/jwks", "https://10.0.0.5/token", "https://localhost/jwks"):
        with pytest.raises(ValueError, match="public"):
            await q.sso._json_request("GET", url)


# ---- turning password sign-in off ----


async def test_password_login_can_be_switched_off_only_when_sso_exists(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await qs.accounts.create_user(
            s, email="root@example.com", password=PW, is_admin=True, must_change_password=False
        )
        with pytest.raises(Conflict) as err:
            await qs.sso.set_password_login(s, False)
        assert err.value.code == "no_sso_provider"  # would lock everyone out
        await provider(qs, s)
        await qs.sso.set_password_login(s, False)
        assert not await qs.sso.password_login_enabled(s)
        with pytest.raises(InvalidCredentials):  # even the right password, for everyone
            await qs.sessions.login(s, email="root@example.com", password=PW, ctx=HOME)
        assert await failure_reason_login(s) == "password_login_disabled"
        with pytest.raises(Conflict) as err2:
            await qs.sso.update_provider(s, "corp", enabled=False)
        assert err2.value.code == "last_sign_in_method"
        with pytest.raises(Conflict):
            await qs.sso.delete_provider(s, "corp")
        await qs.sso.set_password_login(s, True)
        assert (
            await qs.sessions.login(s, email="root@example.com", password=PW, ctx=HOME)
        ).status == "ok"
        await qs.sso.delete_provider(s, "corp")  # fine once passwords work again


async def failure_reason_login(s: AsyncSession) -> str:
    row = (
        (
            await s.execute(
                select(AuditLog)
                .where(AuditLog.event == "auth.sign_in_failed")
                .order_by(AuditLog.id.desc())
            )
        )
        .scalars()
        .first()
    )
    assert row is not None
    return str(row.details["reason"])


def test_the_cli_can_turn_password_login_back_on(tmp_path, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    import asyncio

    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from qauth.cli import main
    from qauth.models import InstanceSetting

    url = f"sqlite+aiosqlite:///{tmp_path}/s.db"
    monkeypatch.setenv("QAUTH_DATABASE_URL", url)
    monkeypatch.setenv("QAUTH_SECRET_KEY", "k" * 32)
    main(["migrate"])

    async def turn_off() -> None:
        engine = create_async_engine(url)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            s.add(InstanceSetting(key="password_login", value={"enabled": False}))
            await s.commit()
        await engine.dispose()

    async def state() -> bool:
        engine = create_async_engine(url)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            row = await s.get(InstanceSetting, "password_login")
        await engine.dispose()
        return bool(row.value["enabled"])

    asyncio.run(turn_off())
    assert asyncio.run(state()) is False
    assert main(["enable-password-login"]) == 0
    assert "on again" in capsys.readouterr().out and asyncio.run(state()) is True


async def test_provider_requests_check_the_host_unless_the_client_is_replaced(  # type: ignore[no-untyped-def]
    make_qauth,
) -> None:
    q = make_qauth(public_url="https://app.example.com")  # private providers not allowed
    with pytest.raises(ValueError, match="public"):
        await q.sso._json_request("GET", "https://localhost/.well-known/openid-configuration")


async def test_an_unverified_self_registered_account_is_not_linked_by_email(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SEC-001: whoever registered the address first, without proving the mailbox, must not get
    the SSO login of its real owner."""
    async with session_factory() as s:
        await provider(qs, s)
        squatter = await qs.accounts.create_user(s, email="ann@example.com", password=PW)
        squatter.self_registered, squatter.email_verified = True, False
        await s.commit()
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp)
        assert await failure_reason(s) == "account_email_unverified"
        assert (await s.execute(select(AuthIdentity))).scalars().all() == []
        # once the mailbox is proven the link works
        squatter.email_verified = True
        await s.commit()
        result = await sign_in(qs, s, idp)
        assert (
            await qs.sessions.authenticate(s, result.tokens.access_token)
        ).user_id == squatter.id


async def test_a_role_holder_is_never_linked_by_email(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    """SEC-436: as SCIM provisioning does, linking by email refuses someone who holds a role."""
    from qauth.models import RoleAssignment

    async with session_factory() as s:
        await provider(qs, s)
        ann = await qs.accounts.create_user(s, email="ann@example.com", password=PW)
        s.add(RoleAssignment(user_id=ann.id, role="viewer", scope_type="instance", scope_id=""))
        await s.commit()
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp)
        assert await failure_reason(s) == "admin_needs_linked_identity"
        assert (await s.execute(select(AuthIdentity))).scalars().all() == []


async def test_an_administrator_is_never_linked_by_email(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    """SEC-054: a provider alone must not be able to claim an admin's address."""
    async with session_factory() as s:
        await provider(qs, s)
        await qs.accounts.create_user(s, email="ann@example.com", password=PW, is_admin=True)
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp)
        assert await failure_reason(s) == "admin_needs_linked_identity"
        assert (await s.execute(select(AuthIdentity))).scalars().all() == []


async def test_an_idp_that_trickles_its_answer_hits_a_total_deadline(qs) -> None:  # type: ignore[no-untyped-def]
    """SRV-366: each read is within the per-read timeout, but the exchange as a whole is not
    allowed to go on for ever."""
    import asyncio

    class Trickle(httpx.AsyncByteStream):
        async def __aiter__(self):  # type: ignore[no-untyped-def]
            while True:
                await asyncio.sleep(0.05)
                yield b" "

    qs.sso.client_factory = lambda: httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=Trickle()))
    )
    qs.sso.request_deadline = 0.3
    started = asyncio.get_running_loop().time()
    with pytest.raises(httpx.ReadTimeout):
        await qs.sso._json_request(
            "GET", "https://idp.example.com/.well-known/openid-configuration"
        )
    assert asyncio.get_running_loop().time() - started < 3
