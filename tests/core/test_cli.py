# SPDX-License-Identifier: Apache-2.0
"""The CLI is synchronous (it runs its own event loop), so these tests are too."""

import asyncio
import io

import pyotp
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from qauth import Qauth, QauthConfig
from qauth.cli import main
from qauth.identity.passwords import PasswordHasher
from qauth.models import AuditLog, RefreshToken, SigningKey, User

PW = "Correct-horse-battery-9"
SECRET = "k" * 32


@pytest.fixture
def env(tmp_path, monkeypatch):  # type: ignore[no-untyped-def]
    url = f"sqlite+aiosqlite:///{tmp_path}/qauth.db"
    monkeypatch.setenv("QAUTH_DATABASE_URL", url)
    monkeypatch.setenv("QAUTH_SECRET_KEY", SECRET)
    monkeypatch.setenv("QAUTH_PRODUCT", "clitest")
    monkeypatch.setenv("QAUTH_KEY_ACTIVATION_DELAY", "0")
    monkeypatch.delenv("QAUTH_REDIS_URL", raising=False)
    assert main(["migrate"]) == 0
    return url


def with_db(url, fn):  # type: ignore[no-untyped-def]
    """Run `fn(q, session)` against the CLI's database from synchronous test code."""

    async def go():  # type: ignore[no-untyped-def]
        engine = create_async_engine(url)
        q = Qauth(
            QauthConfig(secret_key=SECRET, key_activation_delay=0),
            hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1),
        )
        try:
            async with async_sessionmaker(engine, expire_on_commit=False)() as s:
                return await fn(q, s)
        finally:
            await engine.dispose()

    return asyncio.run(go())


def stdin(monkeypatch, text: str) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("sys.stdin", io.StringIO(text + "\n"))


def test_migrate_is_repeatable(env, capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["migrate"]) == 0
    assert "up to date" in capsys.readouterr().out


def test_missing_settings_are_reported(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("QAUTH_DATABASE_URL", raising=False)
    with pytest.raises(SystemExit, match="QAUTH_DATABASE_URL"):
        main(["migrate"])


def test_create_admin_reads_the_password_from_stdin(env, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    stdin(monkeypatch, PW)
    assert (
        main(["create-admin", "--email", "Root@Example.com", "--name", "Root", "--password-stdin"])
        == 0
    )
    out = capsys.readouterr().out
    assert "root@example.com" in out and PW not in out

    async def check(q, s):  # type: ignore[no-untyped-def]
        user = await q.accounts.get_by_email(s, "root@example.com")
        assert user.is_admin and not user.must_change_password and user.display_name == "Root"
        assert (await q.sessions.login(s, email="root@example.com", password=PW)).status == "ok"
        audit = (
            await s.execute(select(AuditLog).where(AuditLog.event == "user.created_by_admin"))
        ).scalar_one()
        assert audit.actor_type == "system" and audit.actor_id == "cli"

    with_db(env, check)


def test_create_admin_rejects_weak_passwords_and_duplicates(env, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    stdin(monkeypatch, "short")
    assert main(["create-admin", "--email", "a@example.com", "--password-stdin"]) == 1
    assert "weak_password" in capsys.readouterr().err
    stdin(monkeypatch, PW)
    assert main(["create-admin", "--email", "a@example.com", "--password-stdin"]) == 0
    stdin(monkeypatch, PW)
    assert main(["create-admin", "--email", "a@example.com", "--password-stdin"]) == 1
    assert "email_taken" in capsys.readouterr().err


def test_reset_password_ends_sessions_and_prints_a_working_temporary_password(  # type: ignore[no-untyped-def]
    env, monkeypatch, capsys
) -> None:
    stdin(monkeypatch, PW)
    main(["create-admin", "--email", "a@example.com", "--password-stdin"])
    token = with_db(env, lambda q, s: _login(q, s))
    capsys.readouterr()
    assert main(["reset-password", "--email", "a@example.com"]) == 0
    temp = capsys.readouterr().out.strip().splitlines()[-1]

    async def check(q, s):  # type: ignore[no-untyped-def]
        from qauth.errors import InvalidToken

        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, token)
        result = await q.sessions.login(s, email="a@example.com", password=temp)
        assert result.status == "ok" and result.must_change_password

    with_db(env, check)
    assert main(["reset-password", "--email", "nobody@example.com"]) == 1


async def _login(q, s):  # type: ignore[no-untyped-def]
    return (await q.sessions.login(s, email="a@example.com", password=PW)).tokens.access_token


def test_mfa_reset(env, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    stdin(monkeypatch, PW)
    main(["create-admin", "--email", "a@example.com", "--password-stdin"])

    async def enroll(q, s):  # type: ignore[no-untyped-def]
        token = await _login(q, s)
        principal = await q.sessions.authenticate(s, token)
        start = await q.mfa.begin_enrollment(s, principal)
        await q.mfa.confirm_enrollment(
            s, principal, pyotp.TOTP(start.secret).at(int(q.clock().timestamp()))
        )
        return (await q.sessions.login(s, email="a@example.com", password=PW)).status

    assert with_db(env, enroll) == "mfa_required"
    capsys.readouterr()
    assert main(["mfa-reset", "--email", "a@example.com"]) == 0
    assert "MFA removed" in capsys.readouterr().out
    assert with_db(env, lambda q, s: _status(q, s)) == "ok"  # password alone works again
    assert main(["mfa-reset", "--email", "nobody@example.com"]) == 1


async def _status(q, s):  # type: ignore[no-untyped-def]
    return (await q.sessions.login(s, email="a@example.com", password=PW)).status


def test_rotate_keys(env, capsys) -> None:  # type: ignore[no-untyped-def]
    async def count(q, s):  # type: ignore[no-untyped-def]
        await q.keys.ring(s)
        return (
            await s.execute(
                select(func.count()).select_from(SigningKey).where(SigningKey.retired_at.is_(None))
            )
        ).scalar_one()

    assert with_db(env, count) == 1
    assert main(["rotate-keys"]) == 0
    assert with_db(env, count) == 2  # the old key still verifies existing tokens
    assert main(["rotate-keys", "--retire-old"]) == 1  # needs confirmation
    assert with_db(env, count) == 2
    assert main(["rotate-keys", "--retire-old", "--yes"]) == 0
    assert "retired 2 old key(s)" in capsys.readouterr().out
    assert with_db(env, count) == 1

    async def audited(q, s):  # type: ignore[no-untyped-def]
        return (
            await s.execute(
                select(func.count()).select_from(AuditLog).where(AuditLog.event == "key.rotated")
            )
        ).scalar_one()

    assert with_db(env, audited) == 2


def test_retire_keys_removes_only_the_inactive_ones(env, capsys) -> None:  # type: ignore[no-untyped-def]
    async def active_kid(q, s):  # type: ignore[no-untyped-def]
        return (await q.keys.ring(s)).active

    async def keys(q, s):  # type: ignore[no-untyped-def]
        return sorted((await q.keys.ring(s)).keys)

    first = with_db(env, active_kid)
    assert main(["rotate-keys"]) == 0
    second = with_db(env, active_kid)
    assert second != first and with_db(env, keys) == sorted([first, second])
    capsys.readouterr()
    assert main(["retire-keys"]) == 0
    assert "retired 1 inactive key(s)" in capsys.readouterr().out
    assert with_db(env, keys) == [second] and with_db(env, active_kid) == second  # nothing rotated
    assert main(["retire-keys"]) == 0  # nothing left to retire is fine
    assert "retired 0" in capsys.readouterr().out


def test_purge_and_maintenance(env, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    stdin(monkeypatch, PW)
    main(["create-admin", "--email", "a@example.com", "--password-stdin"])
    capsys.readouterr()
    assert main(["purge-audit", "--days", "0", "--yes"]) == 1  # zero would delete everything
    assert main(["purge-audit", "--days", "1"]) == 1  # needs confirmation

    async def left(q, s):  # type: ignore[no-untyped-def]
        return (await s.execute(select(func.count()).select_from(AuditLog))).scalar_one()

    assert with_db(env, left) > 0
    capsys.readouterr()
    assert main(["purge-audit", "--days", "1", "--yes"]) == 0
    assert "removed 0 audit row(s) older than 1 days" in capsys.readouterr().out
    assert with_db(env, left) > 0

    async def age(q, s):  # type: ignore[no-untyped-def]
        from datetime import UTC, datetime

        for row in (await s.execute(select(AuditLog))).scalars():
            row.occurred_at = datetime(2000, 1, 1, tzinfo=UTC)
        await s.commit()

    with_db(env, age)
    assert main(["purge-audit", "--days", "1", "--yes"]) == 0
    assert with_db(env, left) == 0
    assert main(["maintenance"]) == 0
    assert "expired refresh token(s)" in capsys.readouterr().out

    async def users(q, s):  # type: ignore[no-untyped-def]
        return (await s.execute(select(func.count()).select_from(User))).scalar_one(), (
            await s.execute(select(func.count()).select_from(RefreshToken))
        ).scalar_one()

    assert with_db(env, users)[0] == 1  # maintenance never touches accounts


def test_delivery_commands_run_and_report_on_an_empty_database(env, capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["send-outbox", "--limit", "5"]) == 0
    assert "sent 0 message(s), 0 failed this pass" in capsys.readouterr().out
    assert main(["deliver-app-events", "--limit", "5"]) == 0
    assert "delivered 0 event(s) to apps, 0 failed this pass" in capsys.readouterr().out
    assert main(["deliver-audit", "--batch", "5"]) == 0
    assert "delivered 0 event(s) to 0 sink(s)" in capsys.readouterr().out
    assert main(["recheck-domains"]) == 0
    assert "0 email domain(s) stopped being verified" in capsys.readouterr().out


def test_the_command_line_reads_every_setting_the_server_does(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """OPS-006: retention, issuer and the like are not dropped by the CLI."""
    from qauth.cli import _config_from_env

    monkeypatch.setenv("QAUTH_SECRET_KEY", "k" * 32)
    monkeypatch.setenv("QAUTH_AUDIT_RETENTION_DAYS", "90")
    monkeypatch.setenv("QAUTH_PUBLIC_URL", "https://id.example.com")
    monkeypatch.setenv("QAUTH_TRUSTED_PROXIES", "10.0.0.0/8")
    config = _config_from_env()
    assert config.audit_retention_days == 90 and config.public_url == "https://id.example.com"
    assert config.product == "cli" and config.trusted_proxies


def test_maintenance_names_a_failed_step_instead_of_a_key_error(env, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    """SRV-368: a failed step leaves only a `failed:<step>` mark; the command reports it."""

    async def partial(q, s):  # type: ignore[no-untyped-def]
        return {"failed:audit_rows": 1, "expired_marks": 2}

    monkeypatch.setattr("qauth.cli.run_maintenance", partial)
    assert main(["maintenance"]) == 1
    cap = capsys.readouterr()
    assert "2 expired mark(s)" in cap.out and "0 audit row(s)" in cap.out
    assert "audit_rows" in cap.err
