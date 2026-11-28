# SPDX-License-Identifier: Apache-2.0
import hashlib

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Qauth, QauthConfig
from qauth.errors import WeakPassword
from qauth.identity.breach import HibpChecker
from qauth.identity.passwords import PasswordHasher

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


# ---- looked at again when someone signs in ----


class Listed:
    """A stand-in for the breach service: the listed passwords are breached; `down` makes it unreachable."""

    def __init__(self, *listed: str) -> None:
        self.listed, self.down, self.calls = set(listed), False, 0

    async def lookup(self, password: str) -> bool | None:
        self.calls += 1
        return None if self.down else password in self.listed

    async def is_breached(self, password: str) -> bool:
        return bool(await self.lookup(password))


async def test_a_password_that_is_listed_now_must_be_changed_at_sign_in(
    make_qauth, session_factory, clock
) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import select

    from qauth import RequestContext
    from qauth.models import AuditLog, OutboxMessage

    q = make_qauth(
        mailer=object(), public_url="https://app.example.com"
    )  # email on, so alerts queue
    PW = "Correct-horse-battery-9"
    home = RequestContext(ip="198.51.100.1")
    async with session_factory() as s:
        await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        await q.accounts.create_user(
            s, email="bo@example.com", password=PW, must_change_password=False
        )
        # the check is off: nothing is asked
        assert (
            await q.sessions.login(s, email="ann@example.com", password=PW, ctx=home)
        ).must_change_password is False

        checker = q.breach_checker = Listed()
        fine = await q.sessions.login(s, email="bo@example.com", password=PW, ctx=home)
        assert fine.must_change_password is False and checker.calls == 1
        again = await q.sessions.login(s, email="bo@example.com", password=PW, ctx=home)
        assert (
            again.must_change_password is False and checker.calls == 1
        )  # once a day, not every time

        checker.listed.add(PW)  # a new breach lists it
        clock.advance(hours=25)
        later = await q.sessions.login(s, email="bo@example.com", password=PW, ctx=home)
        assert later.status == "ok" and later.tokens is not None  # not locked out
        assert later.must_change_password is True
        events = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "password.found_in_breach")))
            .scalars()
            .all()
        )
        assert len(events) == 1
        subjects = [m.subject for m in (await s.execute(select(OutboxMessage))).scalars()]
        assert "Choose a new password" in subjects

        # an unreachable service changes nothing
        checker.down = True
        clock.advance(hours=25)
        ann = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=home)
        assert ann.must_change_password is False


async def test_a_password_change_asks_the_service_once_before_locking_the_row(
    session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    """DB-061: the lookup happens up front (no row lock held over the network call), once."""
    calls: list[str] = []

    class Counting:
        async def is_breached(self, password: str) -> bool:
            calls.append(password)
            return False

    q = Qauth(
        QauthConfig(secret_key="k" * 32, clock=clock, allow_open_bootstrap=True),
        hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1),
        breach_checker=Counting(),
    )
    async with session_factory() as s:
        await q.accounts.create_user(
            s, email="c@example.com", password=PW, must_change_password=False
        )
        login = await q.sessions.login(s, email="c@example.com", password=PW)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        calls.clear()
        await q.credentials.change_password(
            s, principal, current_password=PW, new_password="A-fresh-long-passphrase-5!"
        )
        assert calls == ["A-fresh-long-passphrase-5!"]
        assert await q.lookup_breach("x") is False


async def test_an_outage_does_not_spend_the_daily_recheck(make_qauth, session_factory) -> None:  # type: ignore[no-untyped-def]
    """SRV-054: the claim is only kept after a lookup that gave an answer."""
    from qauth import RequestContext

    q = make_qauth()
    home = RequestContext(ip="198.51.100.1")
    async with session_factory() as s:
        await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        checker = q.breach_checker = Listed(PW)
        checker.down = True
        first = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=home)
        assert first.must_change_password is False and checker.calls == 1
        checker.down = False  # back up: the very next sign-in checks again
        second = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=home)
        assert checker.calls == 2 and second.must_change_password is True


async def test_the_signin_recheck_holds_no_transaction_over_the_lookup(
    make_qauth, session_factory
) -> None:  # type: ignore[no-untyped-def]
    """DB-061: the connection goes back to the pool before the call to the breach service."""
    from qauth import RequestContext

    q = make_qauth()
    holder = {}
    seen: list[bool] = []

    class Watching:
        async def is_breached(self, password: str) -> bool:
            seen.append(holder["s"].in_transaction())
            return False

    async with session_factory() as s:
        holder["s"] = s
        await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        q.breach_checker = Watching()
        await q.sessions.login(
            s, email="ann@example.com", password=PW, ctx=RequestContext(ip="198.51.100.1")
        )
    assert seen == [False]
