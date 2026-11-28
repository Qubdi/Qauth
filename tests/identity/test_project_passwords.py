# SPDX-License-Identifier: Apache-2.0
"""Password rules belong to a pool of people: a full set, copied from QAuth's own when the pool is
made, editable either way (looser or stricter), and never shared with another pool."""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from http_helpers import PW, bearer, build, make_user, signed_in
from qauth.config import RequestContext
from qauth.errors import AuthError, WeakPassword
from qauth.models import Realm

EMAIL = "ann@example.com"
HOME = RequestContext(ip="198.51.100.1")
Factory = async_sessionmaker[AsyncSession]
ON = {"oidc_provider_enabled": True, "public_url": "https://auth.example.com"}
ALL_OFF = {"capital": False, "number": False, "symbol": False, "common": False}


def rules(**kw):  # type: ignore[no-untyped-def]
    """A whole rule set: QAuth's defaults unless told otherwise."""
    base = {
        "min_length": 12,
        "capital": True,
        "number": True,
        "symbol": True,
        "common": True,
        "max_age_days": None,
        "history": 0,
    }
    return {**base, **kw}


async def app(q, s, name="Shop", realm_id=None, **kw):  # type: ignore[no-untyped-def]
    made, _ = await q.oidc.create_client(
        s,
        name=name,
        redirect_uris=["https://shop.example.com/cb"],
        scopes=["openid"],
        realm_id=realm_id,
    )
    if kw:
        await q.projects.update(s, made.client_id, password=rules(**kw))
    return made


async def member(q, s, client, email=EMAIL):  # type: ignore[no-untyped-def]
    return await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, realm_id=client.realm_id
    )


async def test_a_new_pool_starts_from_the_instance_rules(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, password_min_length=14, password_require_symbol=False, password_history=3)
    async with session_factory() as s:
        own = await app(q, s)
        group = await q.realms.create_group(s, "Suite")
        for realm_id in (own.realm_id, group.id):
            got = (await q.realms.password_rules(s, realm_id)).as_dict()
            assert got == rules(min_length=14, symbol=False, history=3)
        stored = (await s.get(Realm, own.realm_id)).password_rules
        assert stored["min_length"] == 14  # a copy: changing the instance later does not move it


async def test_a_pool_can_be_looser_than_the_instance_and_the_instance_is_untouched(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)  # capital, number, symbol, common list and 12 characters
    async with session_factory() as s:
        shop = await app(q, s, **ALL_OFF, min_length=8)
        loose = (await q.realms.password_rules(s, shop.realm_id)).policy
        assert loose.check("alllowercase", "") == []  # nothing else is asked of this pool
        assert loose.min_length == 8
        assert q.policy.check("alllowercase", "") != []  # QAuth's own pool is as strict as before
        assert (await q.realms.password_rules(s)).policy.min_length == 12


async def test_a_pool_can_also_be_stricter(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, password_require_symbol=False)
    async with session_factory() as s:
        shop = await app(q, s, symbol=True, min_length=20, max_age_days=30, history=5)
        got = await q.realms.password_rules(s, shop.realm_id)
        assert got.policy.min_length == 20 and got.policy.require_symbol
        assert got.max_age_days == 30 and got.history == 5
        assert (await q.realms.password_rules(s)).policy.require_symbol is False


async def test_apps_in_a_group_share_rules_and_other_pools_do_not(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        group = await q.realms.create_group(s, "Suite")
        a = await app(q, s, "A", group.id)
        b = await app(q, s, "B", group.id)
        solo = await app(q, s, "Solo")
        await q.projects.update(s, a.client_id, password=rules(min_length=18))  # set through app A
        assert (await q.realms.password_rules(s, b.realm_id)).policy.min_length == 18
        assert (await q.realms.password_rules(s, solo.realm_id)).policy.min_length == 12


async def test_setting_a_password_obeys_the_persons_own_pool(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        shop = await app(q, s, symbol=False)  # no symbol needed here
        docs = await app(q, s, "Docs")  # the defaults
        ann, bob = await member(q, s, shop), await member(q, s, docs, "bob@example.com")
        weak = "NoSymbolsInHere12345"
        for who, client, ok in ((ann, shop, True), (bob, docs, False)):
            login = await q.sessions.login(
                s, email=who.email, password=PW, ctx=HOME, realm_id=client.realm_id
            )
            principal = await q.sessions.authenticate(s, login.tokens.access_token)
            if ok:
                await q.credentials.change_password(
                    s, principal, current_password=PW, new_password=weak
                )
            else:
                with pytest.raises(WeakPassword) as err:
                    await q.credentials.change_password(
                        s, principal, current_password=PW, new_password=weak
                    )
                assert err.value.rules == ["symbol"]


async def test_an_invitation_brings_its_pools_rules(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        shop = await app(q, s, min_length=20)
        _, token = await q.invitations.create(
            s, project=shop.client_id, scope_type="project", scope_id=shop.client_id
        )
        with pytest.raises(
            WeakPassword
        ) as err:  # fine for QAuth's own pool, too short for this one
            await q.accounts.register(s, token=token, email=EMAIL, password="Long-enough-pass-1!")
        assert err.value.rules == ["min_length"]
        made = await q.accounts.register(
            s, token=token, email=EMAIL, password="Long-enough-passphrase-1!"
        )
        assert made.realm_id == shop.realm_id


async def test_a_pool_can_expire_passwords_and_remember_old_ones(
    make_qauth, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        shop = await app(q, s, max_age_days=30, history=2)
        await member(q, s, shop)
        kw = {"email": EMAIL, "password": PW, "ctx": HOME, "realm_id": shop.realm_id}
        clock.advance(days=10)
        assert not (await q.sessions.login(s, **kw)).must_change_password
        clock.advance(days=25)
        late = await q.sessions.login(s, **kw)
        assert late.must_change_password  # QAuth has no age limit; this pool does
        principal = await q.sessions.authenticate(s, late.tokens.access_token)
        second = "Second-long-passphrase-1!"
        await q.credentials.change_password(s, principal, current_password=PW, new_password=second)
        with pytest.raises(WeakPassword) as err:
            await q.credentials.change_password(
                s, principal, current_password=second, new_password=PW
            )
        assert err.value.rules == ["recently_used"]


async def test_a_rule_set_out_of_range_is_refused_not_dropped(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        shop = await app(q, s)
        for bad in (
            rules(min_length=5),
            rules(min_length=500),
            rules(max_age_days=0),
            rules(history=99),
            {k: v for k, v in rules().items() if k != "symbol"},
        ):
            with pytest.raises(AuthError) as err:
                await q.projects.update(s, shop.client_id, password=bad)
            assert err.value.status == 422, bad
        view = await q.projects.update(
            s, shop.client_id, password=rules(symbol=False, min_length=9)
        )
        assert view["password"]["symbol"] is False and view["password"]["min_length"] == 9
        assert view["password_instance"]["symbol"] is True  # what new pools start from


async def test_a_pool_made_before_rules_existed_follows_the_instance(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, password_min_length=15)
    async with session_factory() as s:
        shop = await app(q, s)
        (await s.get(Realm, shop.realm_id)).password_rules = {}
        await s.commit()
        assert (await q.realms.password_rules(s, shop.realm_id)).policy.min_length == 15


async def test_rules_over_http_for_the_sign_in_page_and_the_pools_own_admin(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    web, _ = build(q, session_factory)
    async with session_factory() as s:
        shop = await app(q, s, symbol=False, min_length=16)
        await q.projects.update(s, shop.client_id, access="everyone")
        dana = await make_user(
            type("C", (), {"factory": session_factory, "q": q})(),
            "dana@example.com",
            realm_id=shop.realm_id,
            must_change_password=False,
        )
        await q.projects.add_member(s, shop.client_id, dana.id, administrator=True)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=web), base_url="http://test"
    ) as c:
        plain = (await c.get("/auth/config")).json()["password_rules"]
        asked = (await c.get("/auth/config", params={"client_id": shop.client_id})).json()[
            "password_rules"
        ]
        assert plain["min_length"] == 12 and plain["symbol"] is True
        assert asked["min_length"] == 16 and asked["symbol"] is False
        # the pool's own administrator edits the pool's rules
        token = await signed_in(c, "dana@example.com", shop.client_id)
        await c.post("/auth/step-up", headers=bearer(token), json={"password": PW})
        r = await c.patch(
            f"/auth/admin/projects/{shop.client_id}",
            headers=bearer(token),
            json={"password": rules(min_length=10, capital=False)},
        )
        assert r.status_code == 200 and r.json()["password"]["min_length"] == 10
        again = (await c.get("/auth/config", params={"client_id": shop.client_id})).json()
        assert again["password_rules"]["capital"] is False


# ---- QAuth's own rules: the server settings, changeable from the settings page ----


async def test_qauth_rules_come_from_the_settings_until_saved_and_can_be_reset(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, password_min_length=14, password_history=2)
    async with session_factory() as s:
        assert (await q.realms.instance_rules(s)).as_dict() == rules(min_length=14, history=2)
        assert not await q.realms.instance_rules_customised(s)
        saved = await q.realms.set_instance_rules(
            s, rules(min_length=9, symbol=False, max_age_days=60)
        )
        got = saved.as_dict()
        assert got["min_length"] == 9 and got["symbol"] is False and got["max_age_days"] == 60
        assert await q.realms.instance_rules_customised(s)
        assert (await q.realms.password_rules(s)).policy.min_length == 9  # QAuth's own people
        back = await q.realms.reset_instance_rules(s)
        assert back.as_dict() == rules(min_length=14, history=2)
        assert (await q.realms.instance_rules(s)).policy.min_length == 14


async def test_new_pools_copy_the_saved_rules_and_existing_ones_keep_theirs(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        before = await app(q, s, "Before")
        await q.realms.set_instance_rules(s, rules(min_length=10, capital=False))
        after = await app(q, s, "After")
        group = await q.realms.create_group(s, "Suite")
        assert (await q.realms.password_rules(s, after.realm_id)).policy.min_length == 10
        assert (await q.realms.password_rules(s, group.id)).policy.require_capital is False
        assert (await q.realms.password_rules(s, before.realm_id)).policy.min_length == 12


async def test_the_first_admin_must_meet_the_saved_rules(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(allow_open_bootstrap=True)
    async with session_factory() as s:
        await q.realms.set_instance_rules(s, rules(min_length=30))
        with pytest.raises(WeakPassword) as err:
            await q.accounts.bootstrap(s, email="root@example.com", password=PW)
        assert err.value.rules == ["min_length"]
        await q.accounts.bootstrap(
            s, email="root@example.com", password="Correct-horse-battery-staple-horse-9"
        )


async def test_qauth_rules_are_refused_out_of_range(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        for bad in (rules(min_length=3), rules(history=99), rules(max_age_days=0)):
            with pytest.raises(AuthError):
                await q.realms.set_instance_rules(s, bad)
        assert not await q.realms.instance_rules_customised(s)


async def test_qauth_rules_over_http_need_an_instance_admin_and_a_step_up(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    from http_helpers import bootstrap

    q = make_qauth(**ON)
    web, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=web), base_url="http://test"
    ) as c:
        c.factory, c.q = session_factory, q  # type: ignore[attr-defined]
        await bootstrap(c)
        await make_user(c, "plain@example.com", must_change_password=False)
        root, plain = await signed_in(c), await signed_in(c, "plain@example.com")
        assert (await c.get("/auth/admin/password-rules", headers=bearer(plain))).status_code == 403
        got = (await c.get("/auth/admin/password-rules", headers=bearer(root))).json()
        assert got["customised"] is False and got["rules"]["min_length"] == 12
        denied = await c.put(
            "/auth/admin/password-rules", headers=bearer(root), json=rules(min_length=10)
        )
        assert denied.status_code == 403 and denied.json()["error"]["code"] == "step_up_required"
        await c.post("/auth/step-up", headers=bearer(root), json={"password": PW})
        ok = await c.put(
            "/auth/admin/password-rules",
            headers=bearer(root),
            json=rules(min_length=10, symbol=False),
        )
        assert (
            ok.status_code == 200
            and ok.json()["customised"]
            and ok.json()["rules"]["symbol"] is False
        )
        assert ok.json()["defaults"]["symbol"] is True  # what .env says is still shown
        assert (await c.get("/auth/config")).json()["password_rules"]["min_length"] == 10
        bad = await c.put(
            "/auth/admin/password-rules", headers=bearer(root), json=rules(min_length=2)
        )
        assert bad.status_code == 422
        reset = await c.delete("/auth/admin/password-rules", headers=bearer(root))
        assert reset.status_code == 200 and reset.json()["customised"] is False
        assert (await c.get("/auth/config")).json()["password_rules"]["min_length"] == 12
