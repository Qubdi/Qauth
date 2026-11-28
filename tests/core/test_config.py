# SPDX-License-Identifier: Apache-2.0
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Column, MetaData, Table, insert, select
from sqlalchemy.ext.asyncio import create_async_engine

from qauth.config import QauthConfig, RequestContext, utcnow
from qauth.errors import AuthError, InvalidCredentials, WeakPassword
from qauth.types import UTCDateTime

SECRET = "x" * 32


def test_defaults_are_invite_only_and_safe() -> None:
    cfg = QauthConfig(secret_key=SECRET)
    assert cfg.signup_mode == "invite_only"
    assert cfg.access_ttl == 600
    assert cfg.max_sessions is None
    assert cfg.setup_token is None


def test_short_secret_rejected() -> None:
    with pytest.raises(ValueError, match="secret_key"):
        QauthConfig(secret_key="short")


def test_unknown_signup_mode_rejected() -> None:
    with pytest.raises(ValueError, match="signup_mode"):
        QauthConfig(secret_key=SECRET, signup_mode="anyone")


def test_generated_secret_is_valid() -> None:
    assert QauthConfig(secret_key=QauthConfig.generate_secret())


def test_clock_is_injectable() -> None:
    fixed = datetime(2030, 1, 1, tzinfo=UTC)
    assert QauthConfig(secret_key=SECRET, clock=lambda: fixed).clock() == fixed


def test_utcnow_is_aware() -> None:
    assert utcnow().tzinfo is not None
    assert abs(utcnow() - datetime.now(UTC)) < timedelta(seconds=1)


def test_request_context_defaults_empty() -> None:
    assert RequestContext() == RequestContext(ip="", user_agent="", request_id="")


def test_error_codes_and_status() -> None:
    assert AuthError("x", status=418).status == 418
    err = InvalidCredentials(retry_after=30)
    assert (err.code, err.status, err.retry_after) == ("invalid_credentials", 401, 30)
    weak = WeakPassword(["min_length"])
    assert (weak.code, weak.status, weak.rules) == ("weak_password", 422, ["min_length"])


async def test_utc_datetime_roundtrip_and_naive_rejected() -> None:
    engine = create_async_engine("sqlite+aiosqlite://")
    meta = MetaData()
    t = Table("t", meta, Column("at", UTCDateTime))
    async with engine.begin() as conn:
        await conn.run_sync(meta.create_all)
        moment = datetime(2030, 5, 1, 12, 0, tzinfo=UTC)
        await conn.execute(insert(t).values(at=moment))
        got = (await conn.execute(select(t.c.at))).scalar_one()
        assert got == moment and got.tzinfo is not None
        with pytest.raises(Exception, match="naive datetime"):
            await conn.execute(insert(t).values(at=datetime(2030, 1, 1)))
    await engine.dispose()


def test_secrets_need_32_characters_and_public_url_must_be_an_https_origin() -> None:
    with pytest.raises(ValueError, match="secret_key"):
        QauthConfig(secret_key="x" * 31)
    with pytest.raises(ValueError, match="introspection_secret"):
        QauthConfig(secret_key=SECRET, introspection_secret="short")
    for bad in (
        "app.example.com",
        "http://app.example.com",
        "https://u:p@a.example.com",
        "https://a.example.com/?x=1",
        "ftp://a.example.com",
        "https://",
    ):
        with pytest.raises(ValueError, match="public_url"):
            QauthConfig(secret_key=SECRET, public_url=bad)
    for good in (
        "https://app.example.com",
        "https://app.example.com/base",
        "http://localhost:8000",
    ):
        assert QauthConfig(secret_key=SECRET, public_url=good).public_url == good


@pytest.mark.parametrize(
    "name", ["access_ttl", "login_attempts", "lockout_seconds", "mfa_attempts"]
)
def test_numbers_that_must_be_positive_are_checked(name: str) -> None:
    with pytest.raises(ValueError, match=name):
        QauthConfig(secret_key=SECRET, **{name: 0})
    with pytest.raises(ValueError, match="refresh_grace"):
        QauthConfig(secret_key=SECRET, refresh_grace=-1)
    assert QauthConfig(secret_key=SECRET, refresh_grace=0, max_sessions=None)
    with pytest.raises(ValueError, match="max_sessions"):
        QauthConfig(secret_key=SECRET, max_sessions=0)


def test_trusted_proxies_must_be_addresses_and_a_zero_prefix_warns(caplog) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ValueError, match="trusted_proxies"):
        QauthConfig(secret_key=SECRET, trusted_proxies=("not-an-ip",))
    assert QauthConfig(secret_key=SECRET, trusted_proxies=("10.0.0.0/8", "::1"))
    with caplog.at_level("WARNING", logger="qauth.config"):
        QauthConfig(secret_key=SECRET, trusted_proxies=("0.0.0.0/0",))
    assert "X-Forwarded-For" in caplog.text


@pytest.mark.parametrize("name", ["redis_timeout", "redis_cooldown"])
@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_non_finite_redis_floats_rejected(name, bad):
    with pytest.raises(ValueError, match="finite"):
        QauthConfig(secret_key="k" * 32, **{name: bad})


@pytest.mark.parametrize(
    "name", ["access_ttl", "refresh_ttl", "session_max_age", "known_address_days"]
)
def test_absurd_durations_rejected(name):
    with pytest.raises(ValueError, match="at most"):
        QauthConfig(secret_key="k" * 32, **{name: 10**12})


def test_oidc_provider_needs_public_url() -> None:  # SRV-361
    with pytest.raises(ValueError, match="public_url"):
        QauthConfig(secret_key=SECRET, oidc_provider_enabled=True)
    QauthConfig(
        secret_key=SECRET, oidc_provider_enabled=True, public_url="https://auth.example.com"
    )


def test_webauthn_origin_and_rp_id_are_validated() -> None:  # SRV-053
    ok = {"secret_key": SECRET, "public_url": "https://auth.example.com"}
    QauthConfig(**ok, webauthn_rp_id="example.com")
    QauthConfig(
        secret_key=SECRET, webauthn_origin="https://a.example.com", webauthn_rp_id="example.com"
    )
    for bad in (
        {"webauthn_rp_id": "other.org"},
        {"webauthn_rp_id": "Example.com"},
        {"webauthn_origin": "auth.example.com"},
        {"webauthn_origin": "https://a.example.com/path"},
        {"webauthn_origin": "https://a.example.com", "webauthn_rp_id": "b.org"},
    ):
        with pytest.raises(ValueError, match="webauthn"):
            QauthConfig(**ok, **bad)
