# SPDX-License-Identifier: Apache-2.0
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth.config import RequestContext
from qauth.errors import InvalidCredentials, InvalidToken, NotFound
from qauth.identity.passwords import PasswordHasher
from qauth.models import AuditLog, AuthSession, RefreshToken
from qauth.stores.base import CachedSession

PW = "Correct-horse-battery-9"
EMAIL = "ann@example.com"
HOME = RequestContext(ip="198.51.100.1", user_agent="UA-home")
Factory = async_sessionmaker[AsyncSession]


async def seed(q, s, email=EMAIL, **kw):  # type: ignore[no-untyped-def]
    return await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, **kw
    )


async def login(q, s, email=EMAIL, password=PW, ctx=HOME):  # type: ignore[no-untyped-def]
    return await q.sessions.login(s, email=email, password=password, ctx=ctx)


async def events(s: AsyncSession, name: str) -> list[AuditLog]:
    rows = await s.execute(select(AuditLog).where(AuditLog.event == name).order_by(AuditLog.id))
    return list(rows.scalars())


# ---- login ----


async def test_login_issues_working_tokens(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await seed(q, s)
        result = await login(q, s)
        assert result.status == "ok" and result.tokens and not result.must_change_password
        principal = await q.sessions.authenticate(s, result.tokens.access_token)
        assert principal.user_id == user.id and principal.email == EMAIL
        assert principal.session_id == result.tokens.session_id and principal.kind == "user"
        assert result.tokens.refresh_token.startswith("qr_") and result.tokens.expires_in == 600
        assert (await s.get(type(user), user.id)).last_login_at == q.clock()
        (row,) = await events(s, "auth.sign_in")
        assert (
            row.actor_email == EMAIL and row.ip == HOME.ip and row.details == {"method": "password"}
        )
        sess = await s.get(AuthSession, result.tokens.session_id)
        assert sess.user_agent == "UA-home" and sess.ip == HOME.ip


async def test_email_is_matched_ignoring_case_and_spaces(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await seed(q, s)
        assert (await login(q, s, email="  ANN@Example.COM ")).status == "ok"


async def test_temporary_password_flag_is_reported(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await q.accounts.create_user(s, email=EMAIL, password=PW)  # admin-created: temporary
        result = await login(q, s)
        assert result.must_change_password
        assert (await q.sessions.authenticate(s, result.tokens.access_token)).must_change_password


async def test_every_failure_looks_the_same_and_costs_one_hash(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, monkeypatch
) -> None:
    async with session_factory() as s:
        await seed(q, s)
        await q.accounts.create_user(s, email="sso@example.com", password=None)
        disabled = await seed(q, s, email="off@example.com")
        await q.accounts.disable_user(s, disabled.id)

        calls = []
        real = q.hasher._hasher

        class Spy:
            def hash(self, p):  # type: ignore[no-untyped-def]
                return real.hash(p)

            def verify(self, h, p):  # type: ignore[no-untyped-def]
                calls.append(1)
                return real.verify(h, p)

            def check_needs_rehash(self, h):  # type: ignore[no-untyped-def]
                return real.check_needs_rehash(h)

        monkeypatch.setattr(q.hasher, "_hasher", Spy())
        seen = set()
        for email, password in (
            (EMAIL, "wrong password here"),
            ("nobody@example.com", PW),
            ("sso@example.com", PW),
            ("off@example.com", PW),
            ("not an email", PW),
        ):
            calls.clear()
            with pytest.raises(InvalidCredentials) as err:
                await login(q, s, email=email, password=password)
            assert len(calls) == 1, email  # same cost: no timing difference to measure
            seen.add((err.value.code, err.value.status, str(err.value), err.value.retry_after))
        assert seen == {("invalid_credentials", 401, "invalid_credentials", None)}
        reasons = [r.details["reason"] for r in await events(s, "auth.sign_in_failed")]
        assert reasons == [
            "bad_password",
            "unknown_email",
            "no_password",
            "disabled",
            "unknown_email",
        ]


async def test_failed_logins_store_no_plain_identifier(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        with pytest.raises(InvalidCredentials):
            await login(q, s, email="victim@example.com", password="guess guess guess")
        (row,) = await events(s, "auth.sign_in_failed")
        assert "victim" not in str(row.details) and "guess" not in str(row.details)
        assert row.details["identifier_hash"]


# ---- lockout and rate limits ----


async def test_unknown_addresses_lock_like_known_ones(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(login_attempts=3, lockout_seconds=600)
    async with session_factory() as s:
        await seed(q, s)
        waits = []
        for email in ("ann@example.com", "nobody@example.com"):
            for _ in range(3):
                with pytest.raises(InvalidCredentials):
                    await login(q, s, email=email, password="wrong wrong wrong")
            with pytest.raises(InvalidCredentials) as err:
                await login(q, s, email=email, password="wrong wrong wrong")
            waits.append(err.value.retry_after)
        assert waits[1] is not None and waits[0] == waits[1]  # no way to tell who has an account


async def test_lockout_after_too_many_failures_blocks_even_the_right_password(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    q = make_qauth(login_attempts=3, lockout_seconds=600)
    async with session_factory() as s:
        await seed(q, s)
        for _ in range(3):
            with pytest.raises(InvalidCredentials):
                await login(q, s, password="wrong wrong wrong")
        with pytest.raises(InvalidCredentials) as err:
            await login(q, s)  # right password, but locked
        assert 590 <= err.value.retry_after <= 600
        assert len(await events(s, "auth.lockout")) == 1
        clock.advance(seconds=601)
        assert (await login(q, s)).status == "ok"


async def test_success_resets_the_counter(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(login_attempts=3)
    async with session_factory() as s:
        await seed(q, s)
        for _ in range(2):
            with pytest.raises(InvalidCredentials):
                await login(q, s, password="wrong wrong wrong")
        assert (await login(q, s)).status == "ok"
        for _ in range(2):  # would have locked if the earlier failures still counted
            with pytest.raises(InvalidCredentials):
                await login(q, s, password="wrong wrong wrong")
        assert (await login(q, s)).status == "ok"


async def test_strangers_cannot_lock_the_owner_out(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(login_attempts=2, account_ceiling_multiplier=2, lockout_seconds=600)
    async with session_factory() as s:
        await seed(q, s)
        assert (await login(q, s)).status == "ok"  # HOME becomes a known address
        for i in range(4):  # 4 failures from 4 different addresses reach the account ceiling
            with pytest.raises(InvalidCredentials):
                await login(
                    q, s, password="wrong wrong wrong", ctx=RequestContext(ip=f"203.0.113.{i}")
                )
        with pytest.raises(InvalidCredentials):  # an unknown address is now locked out...
            await login(q, s, ctx=RequestContext(ip="203.0.113.99"))
        assert (await login(q, s)).status == "ok"  # ...but the owner's usual address is not


async def test_known_address_exemption_expires(make_qauth, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(login_attempts=2, account_ceiling_multiplier=1, lockout_seconds=86400 * 60)
    async with session_factory() as s:
        await seed(q, s)
        await login(q, s)
        clock.advance(days=31)
        for i in range(2):
            with pytest.raises(InvalidCredentials):
                await login(
                    q, s, password="wrong wrong wrong", ctx=RequestContext(ip=f"203.0.113.{i}")
                )
        with pytest.raises(InvalidCredentials):
            await login(q, s)  # HOME was last seen 31 days ago: no longer exempt


async def test_per_minute_rate_limit_applies_to_any_outcome(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    q = make_qauth(rate_limit_per_minute=3)
    async with session_factory() as s:
        await seed(q, s)
        for _ in range(3):
            await login(q, s)
        with pytest.raises(InvalidCredentials) as err:
            await login(q, s)
        assert err.value.retry_after is not None
        clock.advance(seconds=61)
        assert (await login(q, s)).status == "ok"
        # another address is not affected by this one's limit
    async with session_factory() as s:
        assert (await login(q, s, ctx=RequestContext(ip="192.0.2.5"))).status == "ok"


async def test_locked_account_costs_one_hash_too(
    make_qauth, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(login_attempts=1)
    async with session_factory() as s:
        await seed(q, s)
        with pytest.raises(InvalidCredentials):
            await login(q, s, password="wrong wrong wrong")
        calls = []
        real = q.hasher._hasher

        class Spy:
            def verify(self, h, p):  # type: ignore[no-untyped-def]
                calls.append(1)
                return real.verify(h, p)

            def hash(self, p):  # type: ignore[no-untyped-def]
                return real.hash(p)

        monkeypatch.setattr(q.hasher, "_hasher", Spy())
        with pytest.raises(InvalidCredentials):
            await login(q, s)
        assert calls == []  # SEC-301: a locked account costs no hash at all


async def test_locked_attempts_write_audit_rows_only_within_a_budget(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    q = make_qauth(login_attempts=1, rate_limit_per_minute=10_000)
    async with session_factory() as s:
        await seed(q, s)
        with pytest.raises(InvalidCredentials):
            await login(q, s, password="wrong wrong wrong")
        for _ in range(30):
            with pytest.raises(InvalidCredentials) as err:
                await login(q, s)
            assert err.value.retry_after is not None  # still told when to come back
        assert 0 < len(await events(s, "auth.sign_in_failed")) < 30


async def test_password_off_for_the_address_is_counted_and_locks_like_any_other(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, monkeypatch
) -> None:
    """SEC-111: in a pool that requires single sign-on, an address that may not use a password
    locks, and says Retry-After, the same as an administrator's does."""
    q = make_qauth(login_attempts=2, lockout_seconds=600)
    async with session_factory() as s:
        await seed(q, s)

        async def refuse(*a, **k):  # type: ignore[no-untyped-def]
            return False

        monkeypatch.setattr(q.sso, "password_allowed", refuse)
        waits = []
        for _ in range(4):
            with pytest.raises(InvalidCredentials) as err:
                await login(q, s)
            waits.append(err.value.retry_after)
        assert waits[0] is None and waits[1] is None and waits[2] is not None


async def test_parallel_burst_cannot_exceed_the_attempt_limit(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, monkeypatch
) -> None:
    """SEC-093: ten guesses at once on one account verify at most `login_attempts` of them."""
    import asyncio

    q = make_qauth(login_attempts=3, rate_limit_per_minute=10_000)
    async with session_factory() as s:
        await seed(q, s)
    calls = []
    real = q.hasher.verify_or_dummy

    def spy(stored, password):  # type: ignore[no-untyped-def]
        calls.append(1)
        return real(stored, password)

    monkeypatch.setattr(q.hasher, "verify_or_dummy", spy)

    async def attempt() -> None:
        async with session_factory() as own:
            with pytest.raises(InvalidCredentials):
                await login(q, own, password="wrong wrong wrong")

    await asyncio.gather(*(attempt() for _ in range(10)))
    assert len(calls) == 3


async def test_known_addresses_survive_a_secret_rotation(session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    """SEC-128: an address remembered under the old key is still known while it is the previous one."""
    from qauth import Qauth, QauthConfig

    def build(key, previous=None):  # type: ignore[no-untyped-def]
        return Qauth(
            QauthConfig(
                secret_key=key,
                secret_key_previous=previous,
                product="test",
                allow_open_bootstrap=True,
            ),
            hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1),
        )

    old, new = build("a" * 32), build("b" * 32, "a" * 32)
    async with session_factory() as s:
        user = await seed(old, s)
        await old.sessions.sign_in_succeeded(s, user, HOME)
        await s.commit()
        assert await new.sessions._is_known(s, user, HOME)
        assert not await new.sessions._is_known(s, user, RequestContext(ip="203.0.113.7"))


async def test_password_is_rehashed_when_costs_change(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth()
    async with session_factory() as s:
        user = await seed(q, s)
        old = user.password_hash
        q.hasher = PasswordHasher(time_cost=2, memory_cost=8, parallelism=1)
        await login(q, s)
        assert (await s.get(type(user), user.id)).password_hash != old


# ---- access tokens ----


async def test_expired_and_garbage_access_tokens(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await seed(q, s)
        token = (await login(q, s)).tokens.access_token
        clock.advance(seconds=601)
        with pytest.raises(InvalidToken) as err:
            await q.sessions.authenticate(s, token)
        assert err.value.code == "token_expired"
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, "garbage")


async def test_refresh_token_is_not_an_access_token(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await seed(q, s)
        pair = (await login(q, s)).tokens
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, pair.refresh_token)


async def test_last_seen_is_updated_at_most_every_interval(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await seed(q, s)
        pair = (await login(q, s)).tokens
        started = q.clock()
        await q.sessions.authenticate(s, pair.access_token)  # first touch claims the marker
        clock.advance(seconds=60)
        await q.sessions.authenticate(s, pair.access_token)
        sess = await s.get(AuthSession, pair.session_id)
        await s.refresh(sess)
        assert sess.last_seen_at == started  # a minute later: not written again
        clock.advance(seconds=300)
        await q.sessions.authenticate(s, pair.access_token)
        await s.refresh(sess)
        assert sess.last_seen_at == q.clock()


# ---- refresh ----


async def test_refresh_rotates_the_token(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await seed(q, s)
        first = (await login(q, s)).tokens
        second = await q.sessions.refresh(s, first.refresh_token, ctx=HOME)
        assert second.refresh_token != first.refresh_token and second.session_id == first.session_id
        assert (
            await q.sessions.authenticate(s, second.access_token)
        ).session_id == first.session_id
        assert (await q.sessions.refresh(s, second.refresh_token)).session_id == first.session_id


async def test_replay_inside_the_grace_window_gets_a_successor_but_is_capped(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await seed(q, s)
        first = (await login(q, s)).tokens
        await q.sessions.refresh(s, first.refresh_token)
        clock.advance(seconds=5)
        for _ in range(3):  # tabs restored together replay the old cookie
            await q.sessions.refresh(s, first.refresh_token)
        with pytest.raises(InvalidToken):  # a fourth replay is treated as theft
            await q.sessions.refresh(s, first.refresh_token)
        assert (await s.get(AuthSession, first.session_id)).revoked_at is not None


async def test_a_grace_replay_does_not_leave_a_second_unwatched_chain(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    async with session_factory() as s:
        await seed(q, s)
        first = (await login(q, s)).tokens
        second = await q.sessions.refresh(s, first.refresh_token)
        clock.advance(seconds=5)
        await q.sessions.refresh(s, first.refresh_token)  # replay inside the grace window
        clock.advance(seconds=11)
        with pytest.raises(InvalidToken):  # the earlier successor is now watched like any used one
            await q.sessions.refresh(s, second.refresh_token)
        assert (await s.get(AuthSession, first.session_id)).revoked_at is not None


async def test_a_session_ends_at_its_absolute_age_however_active(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory, clock
) -> None:
    q = make_qauth(session_max_age=3 * 86400)
    async with session_factory() as s:
        await seed(q, s)
        pair = (await login(q, s)).tokens
        for _ in range(2):  # active every day: refreshing slides idle, not the absolute limit
            clock.advance(days=1)
            pair = await q.sessions.refresh(s, pair.refresh_token)
        clock.advance(days=1, seconds=1)
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, pair.refresh_token)
        assert (await s.get(AuthSession, pair.session_id)).revoke_reason == "max_age"


async def test_reuse_after_the_grace_window_revokes_the_whole_session(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    seen = []
    q.events.on("session.revoked", lambda **kw: seen.append(kw))
    async with session_factory() as s:
        await seed(q, s)
        first = (await login(q, s)).tokens
        second = await q.sessions.refresh(s, first.refresh_token)
        clock.advance(seconds=11)
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, first.refresh_token)  # someone replays the copied token
        with pytest.raises(InvalidToken):  # the legitimate holder is signed out too
            await q.sessions.refresh(s, second.refresh_token)
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, second.access_token)
        assert len(await events(s, "session.refresh_reuse_detected")) == 1
    assert seen[0]["reason"] == "refresh_reuse" and seen[0]["session_ids"] == [first.session_id]


async def test_a_copied_token_is_still_reuse_days_after_it_was_rotated(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, clock
) -> None:
    """SEC-227: used tokens were forgotten after a day, so a late replay was only an unknown token."""
    async with session_factory() as s:
        await seed(q, s)
        first = (await login(q, s)).tokens
        second = await q.sessions.refresh(s, first.refresh_token)
        clock.advance(days=5)
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, first.refresh_token)  # the copy, long after
        assert len(await events(s, "session.refresh_reuse_detected")) == 1
        with pytest.raises(InvalidToken):  # and the session is gone for the legitimate holder too
            await q.sessions.refresh(s, second.refresh_token)


async def test_only_the_most_recent_used_tokens_are_kept(
    make_qauth, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    """SEC-227: `refresh_used_history` bounds the rows a busy sign-in leaves behind."""
    from sqlalchemy import func

    from qauth.models import RefreshToken

    q = make_qauth(refresh_used_history=2)
    async with session_factory() as s:
        await seed(q, s)
        pair = (await login(q, s)).tokens
        for _ in range(5):
            clock.advance(seconds=30)
            pair = await q.sessions.refresh(s, pair.refresh_token)
        used = await s.scalar(
            select(func.count()).select_from(RefreshToken).where(RefreshToken.used_at.is_not(None))
        )
        assert used == 2


async def test_unknown_or_expired_refresh_tokens(q, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await seed(q, s)
        pair = (await login(q, s)).tokens
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, "qr_not-a-real-token")
        clock.advance(days=31)
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, pair.refresh_token)


async def test_idle_sessions_end(make_qauth, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(idle_timeout=3600, access_ttl=86400 * 5)
    async with session_factory() as s:
        await seed(q, s)
        pair = (await login(q, s)).tokens
        clock.advance(seconds=3601)
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, pair.access_token)  # long-lived token, idle session
        sess = await s.get(AuthSession, pair.session_id)
        assert sess.revoked_at is not None and sess.revoke_reason == "idle"


async def test_used_refresh_tokens_are_kept_for_reuse_detection(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    """SEC-227: they used to be forgotten after a day; now they stay (`refresh_used_history`)."""
    async with session_factory() as s:
        await seed(q, s)
        first = (await login(q, s)).tokens
        pair = first
        for _ in range(3):
            pair = await q.sessions.refresh(s, pair.refresh_token)
        clock.advance(days=2)
        pair = await q.sessions.refresh(s, pair.refresh_token)
        count = (await s.execute(select(func.count()).select_from(RefreshToken))).scalar_one()
        assert count == 5  # the four used ones and the live one
        with pytest.raises(InvalidToken):  # an old copy is reuse, and ends the session
            await q.sessions.refresh(s, first.refresh_token)
        assert len(await events(s, "session.refresh_reuse_detected")) == 1


async def test_disabling_a_user_ends_sessions_at_once(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    seen = []
    q.events.on("user.disabled", lambda **kw: seen.append(kw["user_id"]))
    async with session_factory() as s:
        user = await seed(q, s)
        pair = (await login(q, s)).tokens
        await q.accounts.disable_user(
            s, user.id, actor=None or __import__("qauth").audit.Actor("user", "admin", "a@x.io")
        )
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, pair.access_token)
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, pair.refresh_token)
        with pytest.raises(InvalidCredentials):
            await login(q, s)  # cannot sign in again
        await q.accounts.enable_user(s, user.id)
        assert (await login(q, s)).status == "ok"
    assert seen == [user.id]


async def test_logout_and_logout_all(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await seed(q, s)
        laptop = (await login(q, s)).tokens
        phone = (
            await login(q, s, ctx=RequestContext(ip="198.51.100.2", user_agent="UA-phone"))
        ).tokens
        pl = await q.sessions.authenticate(s, laptop.access_token)
        await q.sessions.logout(s, pl)
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, laptop.access_token)
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, laptop.refresh_token)
        pp = await q.sessions.authenticate(s, phone.access_token)  # the other device is untouched
        await q.sessions.logout_all(s, pp)
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, phone.access_token)


async def test_revoke_session_changes_only_own_devices(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        await seed(q, s)
        await seed(q, s, email="bob@example.com")
        a1 = (await login(q, s)).tokens
        a2 = (await login(q, s)).tokens
        b = (await login(q, s, email="bob@example.com")).tokens
        ann = await q.sessions.authenticate(s, a1.access_token)
        listed = {x.id for x in await q.sessions.list_sessions(s, ann.user_id)}
        assert listed == {a1.session_id, a2.session_id}
        with pytest.raises(NotFound):
            await q.sessions.revoke_session(s, ann, b.session_id)  # Bob's session
        with pytest.raises(NotFound):
            await q.sessions.revoke_session(s, ann, uuid.uuid4())
        await q.sessions.revoke_session(s, ann, a2.session_id)
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, a2.access_token)
        await q.sessions.authenticate(s, b.access_token)  # untouched


async def test_max_sessions_drops_the_oldest(make_qauth, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(max_sessions=2)
    async with session_factory() as s:
        await seed(q, s)
        tokens = []
        for _ in range(3):
            clock.advance(seconds=10)
            tokens.append((await login(q, s)).tokens)
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, tokens[0].access_token)
        for t in tokens[1:]:
            await q.sessions.authenticate(s, t.access_token)


async def test_session_version_bump_invalidates_tokens_even_if_rows_are_missed(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    async with session_factory() as s:
        user = await seed(q, s)
        pair = (await login(q, s)).tokens
        u = await s.get(type(user), user.id)
        u.session_version += 1  # a bump without touching session rows
        await s.commit()
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, pair.access_token)


async def test_revocation_cache_is_told_and_can_deny_fast(  # type: ignore[no-untyped-def]
    make_qauth, session_factory: Factory
) -> None:
    from qauth.stores import MemoryEphemeralStore, MemoryThrottleStore
    from qauth.stores.factory import Stores

    class Recording:
        def __init__(self) -> None:
            self.items: dict[uuid.UUID, CachedSession] = {}
            self.revoked: list[uuid.UUID] = []

        async def get(self, sid):  # type: ignore[no-untyped-def]
            return self.items.get(sid)

        async def put(self, sid, value, ttl):  # type: ignore[no-untyped-def]
            self.items.setdefault(sid, value)

        async def revoke(self, sids, ttl):  # type: ignore[no-untyped-def]
            self.revoked += sids
            for sid in sids:
                self.items[sid] = CachedSession(uuid.UUID(int=0), -1, False)

    cache = Recording()
    q = make_qauth(stores=Stores(MemoryThrottleStore(), MemoryEphemeralStore(), cache, "memory"))
    async with session_factory() as s:
        await seed(q, s)
        pair = (await login(q, s)).tokens
        principal = await q.sessions.authenticate(s, pair.access_token)
        assert pair.session_id in cache.items and cache.items[pair.session_id].active
        await q.sessions.logout(s, principal)
        assert cache.revoked == [pair.session_id]
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, pair.access_token)


async def test_peek_refresh_ignores_a_token_that_was_already_rotated(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    """SEC-360: the old cookie signs nobody in once the grace window has passed."""
    async with session_factory() as s:
        await seed(q, s)
        first = (await login(q, s)).tokens
        second = await q.sessions.refresh(s, first.refresh_token)
        assert (
            await q.sessions.peek_refresh(s, first.refresh_token) is not None
        )  # inside the grace window
        clock.advance(seconds=q.config.refresh_grace + 5)
        assert await q.sessions.peek_refresh(s, first.refresh_token) is None
        assert (
            await q.sessions.peek_refresh(s, second.refresh_token) is not None
        )  # the current one lives
