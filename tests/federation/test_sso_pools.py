# SPDX-License-Identifier: Apache-2.0
"""A group or an app connects its own identity provider. A provider belongs to one pool: it finds,
links and invites people in that pool only, and no other pool's provider can reach them."""

import httpx
import pytest
from sqlalchemy import select

from fake_idp import FakeIdp
from http_helpers import PW, Factory
from qauth import RequestContext
from qauth.errors import NotFound
from qauth.federation.sso import SsoNotInvited
from qauth.models import INSTANCE_REALM_ID, AuditLog, AuthIdentity, User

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


async def add(q, s, slug, realm_id):  # type: ignore[no-untyped-def]
    # SEC-170: a pool's provider accepts only listed domains whose ownership was proved
    from qauth.models import PoolDomain

    if realm_id != INSTANCE_REALM_ID:  # QAuth's own pool has no realm row for a domain to point at
        s.add(
            PoolDomain(
                realm_id=realm_id,
                domain="example.com",
                token="t",
                verified_at=q.clock(),
                created_at=q.clock(),
            )
        )
        await s.flush()
    return await q.sso.create_provider(
        s,
        slug=slug,
        label=slug.title(),
        issuer=FakeIdp.issuer,
        client_id="qauth-client",
        client_secret="idp-client-secret",
        allowed_domains=["example.com"],
        realm_id=realm_id,
    )


async def sign_in(q, s, idp, slug, *, email, sub="sub-1", invite=None):  # type: ignore[no-untyped-def]
    url, state_cookie = await q.sso.begin_login(s, slug, invite=invite)
    code = idp.authorize(url, sub=sub, email=email, verified=True)
    state = dict(p.split("=") for p in url.split("?")[1].split("&"))["state"]
    return await q.sso.handle_callback(
        s, slug, code=code, state=state, state_cookie=state_cookie, ctx=HOME
    )


async def pool_with_app(q, s, name="Suite"):  # type: ignore[no-untyped-def]
    realm = await q.realms.create_group(s, name)
    client, _ = await q.oidc.create_client(
        s,
        name=f"{name} app",
        redirect_uris=["https://shop.example.com/cb"],
        scopes=["openid", "email"],
        realm_id=realm.id,
    )
    return realm.id, client


async def test_a_pools_provider_signs_in_that_pools_people_only(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        pool, _ = await pool_with_app(qs, s)
        ann_pool = await qs.accounts.create_user(
            s, email="ann@example.com", password=PW, realm_id=pool, must_change_password=False
        )
        ann_own = await qs.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )  # QAuth's own pool: the same address, another person
        await add(qs, s, "suite-login", pool)
        await add(qs, s, "corp", INSTANCE_REALM_ID)

        result = await sign_in(qs, s, idp, "suite-login", email="ann@example.com")
        assert result.kind == "login" and result.tokens is not None
        got = (await s.execute(select(User).where(User.id == ann_pool.id))).scalar_one()
        assert got.last_login_at is not None
        assert (await s.get(User, ann_own.id)).last_login_at is None  # never touched

        # each pool lists only its own providers
        assert [p["slug"] for p in await qs.sso.public_providers(s, pool)] == ["suite-login"]
        assert [p["slug"] for p in await qs.sso.public_providers(s)] == ["corp"]


async def test_a_provider_cannot_reach_another_pools_people(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        pool, _ = await pool_with_app(qs, s)
        await qs.accounts.create_user(
            s,
            email="only-in-pool@example.com",
            password=PW,
            realm_id=pool,
            must_change_password=False,
        )
        await add(qs, s, "corp", INSTANCE_REALM_ID)
        with pytest.raises(SsoNotInvited):  # QAuth's provider does not find a pool's person
            await sign_in(qs, s, idp, "corp", email="only-in-pool@example.com")
        await qs.accounts.create_user(
            s, email="only-in-qauth@example.com", password=PW, must_change_password=False
        )
        await add(qs, s, "suite-login", pool)
        with pytest.raises(SsoNotInvited):  # and a pool's provider does not find QAuth's
            await sign_in(qs, s, idp, "suite-login", email="only-in-qauth@example.com")


async def test_an_invitation_must_be_for_the_providers_own_pool(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        pool, app = await pool_with_app(qs, s, "Suite")
        _, other_app = await pool_with_app(qs, s, "Other")
        await add(qs, s, "suite-login", pool)
        _, elsewhere = await qs.invitations.create(s, project=other_app.client_id)
        with pytest.raises(SsoNotInvited):
            await sign_in(qs, s, idp, "suite-login", email="new@example.com", invite=elsewhere)
        _, mine = await qs.invitations.create(s, project=app.client_id)
        result = await sign_in(qs, s, idp, "suite-login", email="new@example.com", invite=mine)
        assert result.kind == "login"
        made = (await s.execute(select(User).where(User.email == "new@example.com"))).scalar_one()
        assert made.realm_id == pool and made.password_hash is None  # in the pool, no password


async def test_only_a_providers_own_pool_may_change_it(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        pool, _ = await pool_with_app(qs, s)
        other, _ = await pool_with_app(qs, s, "Other")
        await add(qs, s, "suite-login", pool)
        for call in (
            lambda: qs.sso.update_provider(s, "suite-login", label="x", realm_id=INSTANCE_REALM_ID),
            lambda: qs.sso.update_provider(s, "suite-login", label="x", realm_id=other),
            lambda: qs.sso.delete_provider(s, "suite-login", realm_id=other),
            lambda: qs.sso.test_provider(s, "suite-login", realm_id=INSTANCE_REALM_ID),
        ):
            with pytest.raises(NotFound):
                await call()
        await qs.sso.update_provider(s, "suite-login", label="Suite login", realm_id=pool)
        # a pool's provider is not a way to lock people out: password sign-in stays on
        await qs.sso.delete_provider(s, "suite-login", realm_id=pool)
        assert await qs.sso.list_providers(s, pool) == []


async def test_a_providers_failures_are_in_its_pools_log(qs, idp, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        pool, _ = await pool_with_app(qs, s)
        await add(qs, s, "suite-login", pool)
        with pytest.raises(SsoNotInvited):
            await sign_in(qs, s, idp, "suite-login", email="nobody@example.com")
        rows = (
            (
                await s.execute(
                    select(AuditLog).where(
                        AuditLog.event.like("sso.%") | AuditLog.event.like("auth.sso%")
                    )
                )
            )
            .scalars()
            .all()
        )
        assert rows and all(r.realm_id == pool for r in rows)


async def sso_only_pool(qs, idp, s):  # type: ignore[no-untyped-def]
    """A group whose administrator has signed in through its provider, which is then required."""
    from qauth.errors import Conflict

    pool, app = await pool_with_app(qs, s)
    boss = await qs.accounts.create_user(
        s, email="boss@example.com", password=PW, realm_id=pool, must_change_password=False
    )
    await qs.projects.add_member(s, app.client_id, boss.id, administrator=True)
    ann = await qs.accounts.create_user(
        s, email="ann@example.com", password=PW, realm_id=pool, must_change_password=False
    )
    with pytest.raises(Conflict) as none:  # no provider yet
        await qs.sso.set_password_login(s, False, realm_id=pool, actor_user_id=boss.id)
    assert none.value.code == "no_sso_provider"
    provider = await add(qs, s, "suite-login", pool)
    with pytest.raises(Conflict) as unproven:  # a provider, but the administrator never used it
        await qs.sso.set_password_login(s, False, realm_id=pool, actor_user_id=boss.id)
    assert unproven.value.code == "sso_not_verified"
    # SEC-054: an app administrator is never linked by email alone: the identity is linked first
    s.add(
        AuthIdentity(
            user_id=boss.id, provider_id=provider.id, subject="boss", created_at=qs.clock()
        )
    )
    await s.commit()
    await sign_in(qs, s, idp, "suite-login", email="boss@example.com", sub="boss")
    await qs.sso.set_password_login(s, False, realm_id=pool, actor_user_id=boss.id)
    return pool, app, boss, ann


async def test_requiring_sso_keeps_a_way_back_for_the_pools_administrators(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    from qauth.errors import InvalidCredentials

    async with session_factory() as s:
        pool, _, _boss, _ann = await sso_only_pool(qs, idp, s)
        await qs.accounts.create_user(
            s, email="own@example.com", password=PW, must_change_password=False
        )
        assert not await qs.sso.password_login_enabled(s, pool)
        assert await qs.sso.password_login_enabled(s)  # QAuth's own people are not affected
        # a member can no longer use a password...
        with pytest.raises(InvalidCredentials):
            await qs.sessions.login(
                s, email="ann@example.com", password=PW, ctx=HOME, realm_id=pool
            )
        # ...an administrator still can (the way back if the provider breaks), and QAuth's own can
        ok = await qs.sessions.login(
            s, email="boss@example.com", password=PW, ctx=HOME, realm_id=pool
        )
        assert ok.tokens is not None
        assert (await qs.sessions.login(s, email="own@example.com", password=PW, ctx=HOME)).tokens
        # and the pool can allow passwords again
        await qs.sso.set_password_login(s, True, realm_id=pool)
        assert (
            await qs.sessions.login(
                s, email="ann@example.com", password=PW, ctx=HOME, realm_id=pool
            )
        ).tokens


async def test_an_sso_only_pool_keeps_its_last_provider_and_takes_no_password_sign_ups(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    from qauth.errors import Conflict, Forbidden

    async with session_factory() as s:
        pool, app, _boss, _ann = await sso_only_pool(qs, idp, s)
        with pytest.raises(Conflict) as last:
            await qs.sso.delete_provider(s, "suite-login", realm_id=pool)
        assert last.value.code == "last_sign_in_method"
        with pytest.raises(Conflict):
            await qs.sso.update_provider(s, "suite-login", enabled=False, realm_id=pool)
        _, token = await qs.invitations.create(s, project=app.client_id)
        with pytest.raises(Forbidden) as nope:
            await qs.accounts.register(s, token=token, email="new@example.com", password=PW)
        assert nope.value.code == "password_login_disabled"
        # but they can join through the provider
        result = await sign_in(qs, s, idp, "suite-login", email="new@example.com", invite=token)
        assert result.kind == "login"


async def test_a_pools_provider_with_no_domains_accepts_nobody(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SEC-170: an empty domain list used to mean "every address" for an app's or group's provider."""
    from qauth.federation.sso import SsoFailed

    async with session_factory() as s:
        pool, _ = await pool_with_app(qs, s)
        await qs.accounts.create_user(
            s, email="ann@example.com", password=PW, realm_id=pool, must_change_password=False
        )
        await qs.sso.create_provider(
            s,
            slug="open-door",
            label="Open",
            issuer=FakeIdp.issuer,
            client_id="qauth-client",
            client_secret="idp-client-secret",
            realm_id=pool,
        )
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp, "open-door", email="ann@example.com")


async def test_an_app_administrator_is_not_linked_by_email_alone(
    qs, idp, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SEC-054."""
    from qauth.federation.sso import SsoFailed

    async with session_factory() as s:
        pool, app = await pool_with_app(qs, s)
        boss = await qs.accounts.create_user(
            s, email="boss@example.com", password=PW, realm_id=pool, must_change_password=False
        )
        await qs.projects.add_member(s, app.client_id, boss.id, administrator=True)
        await add(qs, s, "suite-login", pool)
        with pytest.raises(SsoFailed):
            await sign_in(qs, s, idp, "suite-login", email="boss@example.com", sub="boss")
