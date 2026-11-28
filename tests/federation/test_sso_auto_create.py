# SPDX-License-Identifier: Apache-2.0
"""A provider can create accounts on first sign-in, but only for domains it is restricted to (proved
ones for an app or group), only for an address it vouches for, and never for an administrator."""

import httpx
import pytest
from sqlalchemy import select

from fake_idp import FakeIdp
from http_helpers import PW, Factory
from qauth import RequestContext
from qauth.errors import AuthError
from qauth.federation.sso import SsoFailed, SsoNotInvited
from qauth.models import (
    INSTANCE_REALM_ID,
    AuditLog,
    AuthIdentity,
    PoolDomain,
    ProjectMember,
    User,
)

HOME = RequestContext(ip="198.51.100.1", user_agent="UA")


@pytest.fixture
def qs(make_qauth, clock):  # type: ignore[no-untyped-def]
    return make_qauth(
        public_url="https://app.example.com", allow_private_idp=True, oidc_provider_enabled=True
    )


@pytest.fixture
def idp(qs, clock) -> FakeIdp:  # type: ignore[no-untyped-def]
    fake = FakeIdp()
    fake.now = clock().timestamp()
    qs.sso.client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    return fake


async def add(q, s, realm_id=INSTANCE_REALM_ID, *, domains=("acme.com",), auto=True):  # type: ignore[no-untyped-def]
    return await q.sso.create_provider(
        s,
        slug="corp",
        label="Corp",
        issuer=FakeIdp.issuer,
        client_id="qauth-client",
        client_secret="idp-client-secret",
        allowed_domains=list(domains),
        auto_create=auto,
        realm_id=realm_id,
    )


async def sign_in(q, s, idp, *, email, sub="sub-1", verified=True, name=None):  # type: ignore[no-untyped-def]
    url, state_cookie = await q.sso.begin_login(s, "corp")
    extra = {"name": name} if name else {}
    code = idp.authorize(url, sub=sub, email=email, verified=verified, **extra)
    state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
    return await q.sso.handle_callback(
        s, "corp", code=code, state=state, state_cookie=state_cookie, ctx=HOME
    )


async def group_with_app(q, s):  # type: ignore[no-untyped-def]
    realm = await q.realms.create_group(s, "Suite")
    client, _ = await q.oidc.create_client(
        s,
        name="Suite app",
        redirect_uris=["https://shop.example.com/cb"],
        scopes=["openid", "email"],
        realm_id=realm.id,
    )
    return realm.id, client


async def test_a_new_person_from_an_allowed_domain_gets_an_account(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await add(qs, s)
        result = await sign_in(qs, s, idp, email="New.Person@Acme.com", name="New Person")
        assert result.kind == "login" and result.tokens is not None
        user = (
            await s.execute(select(User).where(User.email == "new.person@acme.com"))
        ).scalar_one()
        assert user.realm_id == INSTANCE_REALM_ID and user.email_verified and not user.is_admin
        assert user.password_hash is None and user.display_name == "New Person"
        assert (
            await s.execute(select(AuthIdentity).where(AuthIdentity.user_id == user.id))
        ).scalar_one()
        events = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "user.registered")))
            .scalars()
            .all()
        )
        assert events and events[-1].details["source"] == "sso"
        # the next sign-in finds the same person
        again = await sign_in(qs, s, idp, email="new.person@acme.com")
        assert again.kind == "login"
        assert (
            len(
                (await s.execute(select(User).where(User.email == "new.person@acme.com")))
                .scalars()
                .all()
            )
            == 1
        )


async def test_it_needs_an_allowed_domain_a_vouched_address_and_the_switch(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        with pytest.raises(AuthError) as err:  # never "anyone the provider vouches for"
            await add(qs, s, domains=())
        assert err.value.code == "auto_create_needs_domains"
        await add(qs, s)
        for email, verified in (("x@other.com", True), ("y@acme.com", False), ("nobody", True)):
            with pytest.raises(SsoNotInvited):
                await sign_in(qs, s, idp, email=email, verified=verified, sub=f"s-{email}")
        assert (
            await s.execute(select(User).where(User.email.in_(["x@other.com", "y@acme.com"])))
        ).first() is None
        # off again: back to people who already have an account or an invitation
        await qs.sso.update_provider(s, "corp", auto_create=False)
        with pytest.raises(SsoNotInvited):
            await sign_in(qs, s, idp, email="late@acme.com", sub="late")
        # and the list cannot be emptied while it is on
        await qs.sso.update_provider(s, "corp", auto_create=True)
        with pytest.raises(AuthError) as emptied:
            await qs.sso.update_provider(s, "corp", allowed_domains=[])
        assert emptied.value.code == "auto_create_needs_domains"


async def test_an_app_or_groups_domain_must_be_proved_first(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        pool, app = await group_with_app(qs, s)
        await add(qs, s, pool)
        with pytest.raises(SsoNotInvited):  # listed, not proved
            await sign_in(qs, s, idp, email="ann@acme.com")
        row = (await s.execute(select(PoolDomain).where(PoolDomain.realm_id == pool))).scalar_one()
        row.verified_at = qs.clock()
        await s.commit()
        result = await sign_in(qs, s, idp, email="ann@acme.com")
        assert result.kind == "login"
        ann = (await s.execute(select(User).where(User.email == "ann@acme.com"))).scalar_one()
        assert ann.realm_id == pool
        # they join the pool's apps, with no administrator rights
        member = await s.get(ProjectMember, (ann.id, app.client_id))
        assert member is not None and member.is_admin is False


async def test_an_existing_account_is_linked_not_duplicated_and_admins_are_never_created(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await add(qs, s)
        ann = await qs.accounts.create_user(
            s, email="ann@acme.com", password=PW, must_change_password=False
        )
        await sign_in(qs, s, idp, email="ann@acme.com")
        assert (
            len((await s.execute(select(User).where(User.email == "ann@acme.com"))).scalars().all())
            == 1
        )
        assert (
            await s.execute(select(AuthIdentity).where(AuthIdentity.user_id == ann.id))
        ).scalar_one()
        # an administrator's address is not claimed through a provider (it is not created either)
        admin = await qs.accounts.create_user(
            s, email="boss@acme.com", password=PW, is_admin=True, must_change_password=False
        )
        with pytest.raises(SsoFailed):  # refused: admin_needs_linked_identity
            await sign_in(qs, s, idp, email="boss@acme.com", sub="boss")
        assert (await s.get(User, admin.id)).is_admin is True
        # a disabled person is not brought back by signing in
        await qs.accounts.disable_user(s, ann.id)
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp, email="ann@acme.com")
