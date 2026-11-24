# SPDX-License-Identifier: Apache-2.0
"""A project can add to the password rules (never remove from them), and the strictest of the
instance and every project a person belongs to applies when they set a password."""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from http_helpers import build
from qauth.config import RequestContext
from qauth.errors import AuthError, WeakPassword

PW = "Correct-horse-battery-9"
EMAIL = "ann@example.com"
HOME = RequestContext(ip="198.51.100.1")
Factory = async_sessionmaker[AsyncSession]
LOOSE = {  # an instance that asks for length only, so a project has something to add
    "password_require_capital": False,
    "password_require_number": False,
    "password_require_symbol": False,
}


ON = {"oidc_provider_enabled": True, "public_url": "https://auth.example.com"}


async def project(q, s, name="Shop", *, members=(), **password):  # type: ignore[no-untyped-def]
    made, _ = await q.oidc.create_client(
        s, name=name, redirect_uris=["https://shop.example.com/cb"], scopes=["openid"]
    )
    if password:
        await q.projects.update(s, made.client_id, password=password)
    for user in members:
        await q.projects.add_member(s, made.client_id, user.id)
    return made


async def person(q, s, email=EMAIL):  # type: ignore[no-untyped-def]
    return await q.accounts.create_user(s, email=email, password=PW, must_change_password=False)


async def rules_for(q, s, user):  # type: ignore[no-untyped-def]
    return await q.projects.password_rules(s, user_id=user.id)


async def test_a_project_adds_demands_for_its_members_only(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, **LOOSE)
    async with session_factory() as s:
        ann, bob = await person(q, s), await person(q, s, "bob@example.com")
        await project(q, s, members=[ann], symbol=True, capital=True, min_length=16)
        mine, theirs = await rules_for(q, s, ann), await rules_for(q, s, bob)
        assert mine.policy.check("longenoughpassword1", "") == ["uppercase", "symbol"]
        assert mine.policy.min_length == 16
        assert theirs.policy.check("longenoughpassword1", "") == []  # bob is not in the project
        assert theirs.policy.min_length == 12


async def test_the_strictest_of_all_projects_wins(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, **LOOSE, password_history=1, password_max_age_days=90)
    async with session_factory() as s:
        ann = await person(q, s)
        await project(q, s, "A", members=[ann], min_length=14, max_age_days=60, history=3)
        await project(q, s, "B", members=[ann], min_length=18, max_age_days=30, number=True)
        got = await rules_for(q, s, ann)
        assert got.policy.min_length == 18 and got.policy.require_number
        assert got.max_age_days == 30 and got.history == 3


async def test_a_project_cannot_loosen_what_the_instance_asks(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)  # capital, number, symbol and the common list are all on
    async with session_factory() as s:
        ann = await person(q, s)
        await project(q, s, members=[ann], min_length=8)  # asks for less than 12
        got = (await rules_for(q, s, ann)).policy
        assert got.min_length == 12
        assert got.require_capital and got.require_number and got.require_symbol and got.block_common


async def test_a_project_that_lets_everyone_in_applies_to_everyone(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, **LOOSE)
    async with session_factory() as s:
        ann = await person(q, s)
        made = await project(q, s, symbol=True)
        assert (await rules_for(q, s, ann)).policy.require_symbol is False  # members only: not ann
        await q.projects.update(s, made.client_id, access="everyone")
        assert (await rules_for(q, s, ann)).policy.require_symbol is True


async def test_a_disabled_project_asks_for_nothing(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, **LOOSE)
    async with session_factory() as s:
        ann = await person(q, s)
        made = await project(q, s, members=[ann], symbol=True)
        made.enabled = False
        await s.commit()
        assert (await rules_for(q, s, ann)).policy.require_symbol is False


async def test_setting_a_password_obeys_the_project(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, **LOOSE)
    async with session_factory() as s:
        ann = await person(q, s)
        await project(q, s, members=[ann], symbol=True)
        login = await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        with pytest.raises(WeakPassword) as err:
            await q.credentials.change_password(
                s, principal, current_password=PW, new_password="NoSymbolsInHere12345"
            )
        assert err.value.rules == ["symbol"]
        await q.credentials.change_password(
            s, principal, current_password=PW, new_password="Has-a-symbol-12345"
        )


async def test_an_invitation_to_a_project_brings_its_demands(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, **LOOSE)
    async with session_factory() as s:
        made = await project(q, s, min_length=20)
        assert (await q.projects.password_rules(s)).policy.min_length == 12
        asked = await q.projects.password_rules(s, client_id=made.client_id)
        assert asked.policy.min_length == 20


async def test_a_project_can_expire_passwords_and_remember_old_ones(make_qauth, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        ann = await person(q, s)
        await project(q, s, members=[ann], max_age_days=30, history=2)
        clock.advance(days=10)
        assert not (await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)).must_change_password
        clock.advance(days=25)
        late = await q.sessions.login(s, email=EMAIL, password=PW, ctx=HOME)
        assert late.must_change_password  # the instance has no age limit; the project does
        principal = await q.sessions.authenticate(s, late.tokens.access_token)
        second = "Second-long-passphrase-1!"
        await q.credentials.change_password(s, principal, current_password=PW, new_password=second)
        with pytest.raises(WeakPassword) as err:
            await q.credentials.change_password(s, principal, current_password=second, new_password=PW)
        assert err.value.rules == ["recently_used"]


async def test_choices_out_of_range_are_refused_not_dropped(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON)
    async with session_factory() as s:
        made = await project(q, s)
        for bad in ({"min_length": 5}, {"min_length": 500}, {"max_age_days": 0}, {"history": 99}):
            with pytest.raises(AuthError) as err:
                await q.projects.update(s, made.client_id, password=bad)
            assert err.value.status == 422, bad
        view = await q.projects.update(s, made.client_id, password={"symbol": True, "min_length": 20})
        assert view["password"]["symbol"] is True and view["password_effective"]["min_length"] == 20
        assert view["password_instance"]["min_length"] == 12  # what the instance asks anyway


async def test_the_sign_in_page_and_admin_api_show_the_project_rules(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(**ON, **LOOSE)
    app, _ = build(q, session_factory)
    async with session_factory() as s:
        made = await project(q, s, min_length=22, symbol=True)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        plain = (await c.get("/auth/config")).json()["password_rules"]
        asked = (await c.get("/auth/config", params={"client_id": made.client_id})).json()["password_rules"]
    assert plain["min_length"] == 12 and plain["symbol"] is False
    assert asked["min_length"] == 22 and asked["symbol"] is True
