# SPDX-License-Identifier: Apache-2.0
import hashlib

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Qauth, QauthConfig
from qauth.breach import HibpChecker
from qauth.errors import WeakPassword
from qauth.passwords import PasswordHasher

Factory = async_sessionmaker[AsyncSession]
PW = "Correct-horse-battery-9"


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest().upper()


def hibp(handler) -> HibpChecker:  # type: ignore[no-untyped-def]
    return HibpChecker(httpx.AsyncClient(transport=httpx.MockTransport(handler)))


async def test_only_the_first_five_characters_leave_the_server() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="")

    await hibp(handler).is_breached("hunter2hunter2")
    (request,) = seen
    digest = sha1("hunter2hunter2")
    assert request.url.path.endswith("/" + digest[:5])
    assert digest[5:] not in str(request.url) and "hunter2" not in str(request.url)
    assert request.headers["add-padding"] == "true"


async def test_a_listed_password_is_breached_and_padding_rows_are_ignored() -> None:
    digest = sha1("leaked password 1")

    def handler(request: httpx.Request) -> httpx.Response:
        body = f"{digest[5:]}:4242\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\n"
        return httpx.Response(200, text=body)

    checker = hibp(handler)
    assert await checker.is_breached("leaked password 1") is True
    assert await checker.is_breached("some other password") is False

    padding_only = hibp(lambda r: httpx.Response(200, text=f"{digest[5:]}:0\n"))
    assert await padding_only.is_breached("leaked password 1") is False  # count 0 is padding


async def test_an_unreachable_service_fails_open_unless_told_otherwise() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route")

    assert await hibp(down).is_breached("anything at all") is False
    closed = HibpChecker(httpx.AsyncClient(transport=httpx.MockTransport(down)), fail_closed=True)
    assert await closed.is_breached("anything at all") is True
    err500 = hibp(lambda r: httpx.Response(503))
    assert await err500.is_breached("anything at all") is False


async def test_the_failure_log_does_not_hold_the_request_url(caplog) -> None:  # type: ignore[no-untyped-def]
    with caplog.at_level("WARNING", logger="qauth.breach"):
        assert await hibp(lambda r: httpx.Response(503)).is_breached("anything at all") is False
    digest = sha1("anything at all")
    assert "HTTPStatusError" in caplog.text
    assert digest[:5] not in caplog.text and "http" not in caplog.text.lower().replace(
        "httpstatuserror", ""
    )


async def test_it_guards_every_place_a_password_is_set(session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    class Leaked:
        async def is_breached(self, password: str) -> bool:
            return password.lower().startswith("leaked")

    q = Qauth(
        QauthConfig(secret_key="k" * 32, clock=clock, allow_open_bootstrap=True),
        hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1),
        breach_checker=Leaked(),
    )
    async with session_factory() as s:
        for call in (
            q.accounts.bootstrap(s, email="a@example.com", password="Leaked-and-long-enough-8!"),
            q.accounts.create_user(s, email="b@example.com", password="Leaked-and-long-enough-8!"),
        ):
            with pytest.raises(WeakPassword) as err:
                await call
            assert err.value.rules == ["breached"]
        user = await q.accounts.create_user(
            s, email="c@example.com", password=PW, must_change_password=False
        )
        login = await q.sessions.login(s, email="c@example.com", password=PW)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        with pytest.raises(WeakPassword):
            await q.credentials.change_password(
                s, principal, current_password=PW, new_password="Leaked-but-fine-9!"
            )
        with pytest.raises(WeakPassword):
            await q.credentials.admin_reset_password(s, user.id, new_password="Leaked-but-fine-9!")
        _, token = await q.invitations.create(s)
        with pytest.raises(WeakPassword):
            await q.accounts.register(
                s, token=token, email="d@example.com", password="Leaked-and-long-enough-8!"
            )
        # a password the checker accepts still works, and rule failures take priority
        await q.credentials.change_password(
            s, principal, current_password=PW, new_password="A-fresh-long-passphrase-5!"
        )
        with pytest.raises(WeakPassword) as err:
            await q.check_password("leaked", "")
        assert "min_length" in err.value.rules


async def test_the_check_is_off_by_default(q) -> None:  # type: ignore[no-untyped-def]
    assert q.breach_checker is None
    await q.check_password("A-perfectly-fine-passphrase-6!")
