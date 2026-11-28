# SPDX-License-Identifier: Apache-2.0
"""Changing `secret_key` (`qauth rotate-secret`): everything it encrypts is re-encrypted in one go,
rolling back is the same run with the keys swapped, and what cannot be carried over is said."""

import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from qauth import Qauth, QauthConfig
from qauth.cli import main
from qauth.errors import AuthError
from qauth.identity.passwords import PasswordHasher
from qauth.models import (
    AuditLog,
    InstanceSetting,
    SigningKey,
    SsoProvider,
    User,
)

A, B, C = "a" * 32, "b" * 32, "c" * 32


def make(key: str, previous: str | None = None) -> Qauth:
    return Qauth(
        QauthConfig(secret_key=key, secret_key_previous=previous, product="test"),
        hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1),
    )


async def seed(q: Qauth, session) -> dict:  # type: ignore[no-untyped-def]
    """Things stored under q's key: a signing key, an authenticator, a provider, mail and sink
    passwords, and a recovery code."""
    await q.keys.ring(session)  # makes the first signing key
    user = await q.accounts.create_user(
        session,
        email="ann@example.com",
        password="Correct-horse-battery-9",
        must_change_password=False,
    )
    user.mfa_enabled = True
    user.mfa_secret_enc = q.box.encrypt("JBSWY3DPEHPK3PXP")
    session.add(
        SsoProvider(
            slug="corp",
            label="Corp",
            issuer="https://idp.example.com",
            client_id="c",
            client_secret_enc=q.box.encrypt("idp-secret"),
            created_at=q.clock(),
        )
    )
    session.add(
        InstanceSetting(
            key="email", value={"host": "smtp", "password_enc": q.box.encrypt("mail-pw")}
        )
    )
    session.add(
        InstanceSetting(
            key="audit_sink", value={"url": "https://x", "secret_enc": q.box.encrypt("sink")}
        )
    )
    await session.commit()
    return {"user": user.id, "code": "abcd-efgh"}


async def readable_under(q: Qauth, session) -> None:  # type: ignore[no-untyped-def]
    """Everything seeded can be read by q (the keys, the authenticator, the provider, settings)."""
    ring = await q.keys.ring(session)
    assert ring.keys
    user = (await session.execute(select(User))).scalar_one()
    assert q.box.decrypt(user.mfa_secret_enc) == "JBSWY3DPEHPK3PXP"
    assert (
        q.box.decrypt((await session.execute(select(SsoProvider))).scalar_one().client_secret_enc)
        == "idp-secret"
    )
    email = await session.get(InstanceSetting, "email")
    assert q.box.decrypt(email.value["password_enc"]) == "mail-pw"
    sink = await session.get(InstanceSetting, "audit_sink")
    assert q.box.decrypt(sink.value["secret_enc"]) == "sink"


async def test_everything_is_re_encrypted_in_one_go_and_can_be_rolled_back(session_factory) -> None:  # type: ignore[no-untyped-def]
    old = make(A)
    async with session_factory() as s:
        await seed(old, s)
    # the servers are restarted with the new key and the old one as the previous
    new = make(B, A)
    async with session_factory() as s:
        await readable_under(new, s)  # still readable while both are set

    # --check counts and changes nothing
    async with session_factory() as s:
        dry = await new.secret_rotation.run(s, dry_run=True)
    assert dry.dry_run and sum(dry.rotated.values()) == 5 and not dry.unreadable
    async with session_factory() as s:
        key = (await s.execute(select(SigningKey))).scalars().first()
        assert old.box.decrypt(key.private_enc)  # still the old key's

    async with session_factory() as s:
        report = await new.secret_rotation.run(s)
    assert report.rotated == {
        "signing keys": 1,
        "single sign-on provider secrets": 1,
        "authenticator secrets": 1,
        "mail and log-delivery passwords": 2,
    }
    assert any("recovery codes" in line for line in report.not_carried_over)
    async with session_factory() as s:
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "secret.rotated")))
            .scalars()
            .all()
        )
    assert len(rows) == 1 and rows[0].details["rotated"] == 5

    # the previous key is no longer needed to read anything
    only_new = make(B)
    async with session_factory() as s:
        await readable_under(only_new, s)
    # a second run finds nothing left to do
    async with session_factory() as s:
        again = await new.secret_rotation.run(s)
    assert again.rotated == {} and sum(again.current.values()) == 5

    # rollback: the same run with the two keys swapped
    back = make(A, B)
    async with session_factory() as s:
        await back.secret_rotation.run(s)
    async with session_factory() as s:
        await readable_under(make(A), s)
    with pytest.raises(AuthError):  # and the new key no longer opens it
        async with session_factory() as s:
            await readable_under(make(B), s)


async def test_keyed_hashes_are_accepted_under_both_keys_but_not_carried_over() -> None:
    old, both, only_new = make(A), make(B, A), make(B)
    code = "recovery:abcdefgh"
    stored = old.keyed.hash(code)
    assert stored in both.keyed.hashes(code)  # found while the previous key is set
    assert stored not in only_new.keyed.hashes(code)  # gone once it is dropped
    assert both.keyed.hashes(code)[0] == only_new.keyed.hash(code)
    assert only_new.keyed.hashes(code) == [only_new.keyed.hash(code)]


async def test_a_recovery_code_made_before_the_rotation_works_only_while_the_previous_key_is_set(  # type: ignore[no-untyped-def]
    session_factory,
) -> None:
    old = make(A)
    async with session_factory() as s:
        info = await seed(old, s)
        codes = await old.mfa._new_recovery_codes(s, info["user"])
        await s.commit()
    # once the previous key is dropped the old hash is not found: the codes must be renewed
    async with session_factory() as s:
        user = await s.get(User, info["user"])
        assert await make(B).mfa.check_code(s, user, codes[1]) is None
    # while it is set, the code works (once)
    async with session_factory() as s:
        user = await s.get(User, info["user"])
        assert await make(B, A).mfa.check_code(s, user, codes[0]) == "recovery"
        await s.commit()
    async with session_factory() as s:
        user = await s.get(User, info["user"])
        assert await make(B, A).mfa.check_code(s, user, codes[0]) is None  # used


async def test_a_value_neither_key_opens_stops_everything_unless_skipped(session_factory) -> None:  # type: ignore[no-untyped-def]
    old = make(A)
    async with session_factory() as s:
        await seed(old, s)
        s.add(
            InstanceSetting(key="stray", value={"password_enc": make(C).box.encrypt("who knows")})
        )
        await s.commit()
    new = make(B, A)
    async with session_factory() as s:
        with pytest.raises(AuthError) as err:
            await new.secret_rotation.run(s)
    assert err.value.code == "secret_unreadable" and err.value.extra["unreadable"] == 1
    async with session_factory() as s:  # nothing was written
        key = (await s.execute(select(SigningKey))).scalars().first()
        assert not new.box.is_current(key.private_enc)
    async with session_factory() as s:
        report = await new.secret_rotation.run(s, skip_unreadable=True)
    assert report.skipped and report.unreadable == {"mail and log-delivery passwords": 1}
    async with session_factory() as s:
        key = (await s.execute(select(SigningKey))).scalars().first()
        assert new.box.is_current(key.private_enc)
        stray = await s.get(InstanceSetting, "stray")
        assert make(C).box.decrypt(stray.value["password_enc"]) == "who knows"  # left as it was


async def test_it_needs_the_previous_key(session_factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        with pytest.raises(AuthError) as err:
            await make(B).secret_rotation.run(s)
    assert err.value.code == "secret_key_previous_missing"


def test_the_previous_key_must_be_long_and_different() -> None:
    with pytest.raises(ValueError):
        QauthConfig(secret_key=A, secret_key_previous="short")
    with pytest.raises(ValueError):
        QauthConfig(secret_key=A, secret_key_previous=A)


# ---- the command ----


@pytest.fixture
def env(tmp_path, monkeypatch):  # type: ignore[no-untyped-def]
    url = f"sqlite+aiosqlite:///{tmp_path}/qauth.db"
    monkeypatch.setenv("QAUTH_DATABASE_URL", url)
    monkeypatch.setenv("QAUTH_SECRET_KEY", A)
    monkeypatch.setenv("QAUTH_PRODUCT", "clitest")
    monkeypatch.delenv("QAUTH_REDIS_URL", raising=False)
    monkeypatch.delenv("QAUTH_SECRET_KEY_PREVIOUS", raising=False)
    assert main(["migrate"]) == 0
    return url


def with_db(url, key, fn):  # type: ignore[no-untyped-def]
    async def go():  # type: ignore[no-untyped-def]
        engine = create_async_engine(url)
        try:
            async with async_sessionmaker(engine, expire_on_commit=False)() as s:
                return await fn(make(key), s)
        finally:
            await engine.dispose()

    return asyncio.run(go())


def test_the_command_checks_then_rotates_and_rolls_back(env, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    with_db(env, A, seed)
    # without the previous key it explains what to set
    assert main(["rotate-secret", "--check"]) == 1
    assert "QAUTH_SECRET_KEY_PREVIOUS" in capsys.readouterr().err
    monkeypatch.setenv("QAUTH_SECRET_KEY", B)
    monkeypatch.setenv("QAUTH_SECRET_KEY_PREVIOUS", A)
    # changing needs --yes
    assert main(["rotate-secret"]) == 1
    capsys.readouterr()
    assert main(["rotate-secret", "--check"]) == 0
    out = capsys.readouterr().out
    assert "would be re-encrypted" in out and "not carried over" in out
    assert main(["rotate-secret", "--yes"]) == 0
    assert "re-encrypted" in capsys.readouterr().out
    with_db(env, B, readable_under)
    # a wrong pair of keys stops it, naming the problem
    monkeypatch.setenv("QAUTH_SECRET_KEY", C)
    monkeypatch.setenv("QAUTH_SECRET_KEY_PREVIOUS", A)
    assert main(["rotate-secret", "--yes"]) == 2
    assert "neither key" in capsys.readouterr().err
    # rollback: swap the keys
    monkeypatch.setenv("QAUTH_SECRET_KEY", A)
    monkeypatch.setenv("QAUTH_SECRET_KEY_PREVIOUS", B)
    assert main(["rotate-secret", "--yes"]) == 0
    with_db(env, A, readable_under)


async def test_a_bootstrapped_instance_with_a_bare_true_setting_rotates(session_factory) -> None:  # type: ignore[no-untyped-def]
    """SEC-390: the `bootstrapped` setting is a bare true, not a dict; it used to crash the run."""
    old = make(A)
    async with session_factory() as s:
        await seed(old, s)
        s.add(InstanceSetting(key="bootstrapped", value=True))
        await s.commit()
    new = make(B, A)
    async with session_factory() as s:
        report = await new.secret_rotation.run(s)
    assert sum(report.rotated.values()) == 5 and not report.unreadable
