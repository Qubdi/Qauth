# SPDX-License-Identifier: Apache-2.0
import pytest
from qauth_server.settings import Settings, SettingsError

SECRET = "s" * 40
BASE = {"QAUTH_SECRET_KEY": SECRET, "QAUTH_DATABASE_URL": "postgresql+asyncpg://u:p@db/qauth"}


def load(**extra: str) -> Settings:
    return Settings.from_env({**BASE, **extra})


def test_database_pool_settings_apply_to_postgres_only() -> None:
    from qauth_server.app import engine_options

    s = load(QAUTH_DB_POOL_SIZE="3", QAUTH_DB_MAX_OVERFLOW="0", QAUTH_DB_CONNECT_TIMEOUT="4")
    options = engine_options(s)
    assert options["pool_size"] == 3 and options["max_overflow"] == 0
    assert (
        options["connect_args"]["timeout"] == 4
        and options["connect_args"]["statement_cache_size"] == 100
    )
    limits = options["connect_args"]["server_settings"]  # DB-027
    assert limits == {"statement_timeout": "60000", "idle_in_transaction_session_timeout": "60000"}
    assert options["pool_recycle"] == 1800
    pooled = engine_options(load(QAUTH_DB_STATEMENT_CACHE_SIZE="0"))  # PgBouncer, transaction mode
    assert pooled["connect_args"]["statement_cache_size"] == 0
    with pytest.raises(SettingsError, match="QAUTH_DB_STATEMENT_CACHE_SIZE"):
        load(QAUTH_DB_STATEMENT_CACHE_SIZE="-1")
    s.database_url = "sqlite+aiosqlite:///x.db"
    assert engine_options(s) == {"pool_pre_ping": True, "hide_parameters": True}
    with pytest.raises(SettingsError, match="QAUTH_DB_POOL_SIZE"):
        load(QAUTH_DB_POOL_SIZE="0")


def test_minimal_environment_uses_safe_defaults() -> None:
    s = load()
    assert s.config.secret_key == SECRET and s.config.signup_mode == "invite_only"
    assert s.database_url.startswith("postgresql+asyncpg://")
    assert (s.cookie_secure, s.auto_migrate, s.background, s.ui, s.port, s.prefix) == (
        True,
        False,  # migrations run at deploy (`qauth migrate`), not on every replica's start
        True,
        True,
        8080,
        "/auth",
    )
    assert s.config.redis_url is None and s.config.setup_token is None


def test_every_config_field_is_settable_with_the_right_type() -> None:
    s = load(
        QAUTH_PUBLIC_URL="https://app.example.com",
        QAUTH_ACCESS_TTL="300",
        QAUTH_MFA_ADMINS_REQUIRED="false",
        QAUTH_TRUSTED_PROXIES="10.0.0.0/8, 192.168.0.0/16",
        QAUTH_MFA_REQUIRED_ROLES="owner,admin,billing",
        QAUTH_MAX_SESSIONS="3",
        QAUTH_REDIS_COOLDOWN="2.5",
        QAUTH_PASSWORD_MAX_AGE_DAYS="90",
        QAUTH_REDIS_URL="redis://redis:6379/0",
        QAUTH_SETUP_TOKEN="a-long-setup-token-0123456789abcdef0123",
    )
    c = s.config
    assert (
        c.public_url == "https://app.example.com"
        and c.access_ttl == 300
        and c.mfa_admins_required is False
    )
    assert c.trusted_proxies == ("10.0.0.0/8", "192.168.0.0/16")
    assert c.mfa_required_roles == frozenset({"owner", "admin", "billing"})
    assert c.max_sessions == 3 and c.redis_cooldown == 2.5 and c.password_max_age_days == 90
    assert (
        c.redis_url == "redis://redis:6379/0"
        and c.setup_token == "a-long-setup-token-0123456789abcdef0123"
    )


def test_optional_values_can_be_cleared() -> None:
    assert load(QAUTH_MAX_SESSIONS="none").config.max_sessions is None
    assert load(QAUTH_SETUP_TOKEN="").config.setup_token is None


def test_server_only_settings() -> None:
    s = load(
        QAUTH_HOST="127.0.0.1",
        QAUTH_PORT="9000",
        QAUTH_AUTO_MIGRATE="no",
        QAUTH_BACKGROUND="0",
        QAUTH_COOKIE_SECURE="false",
        QAUTH_REFRESH_IN_BODY="yes",
        QAUTH_UI="off",
        QAUTH_LOG_LEVEL="debug",
        QAUTH_PREFIX="/id",
    )
    assert (s.host, s.port, s.auto_migrate, s.background, s.cookie_secure) == (
        "127.0.0.1",
        9000,
        False,
        False,
        False,
    )
    assert (s.refresh_in_body, s.ui, s.log_level, s.prefix) == (True, False, "debug", "/id")


def test_secrets_can_come_from_files(tmp_path) -> None:  # type: ignore[no-untyped-def]
    secret, db = tmp_path / "secret", tmp_path / "db"
    secret.write_text(SECRET + "\n")
    db.write_text("sqlite+aiosqlite:///x.db\n")
    s = Settings.from_env(
        {"QAUTH_SECRET_KEY_FILE": str(secret), "QAUTH_DATABASE_URL_FILE": str(db)}
    )
    assert (
        s.config.secret_key == SECRET and s.database_url == "sqlite+aiosqlite:///x.db"
    )  # trailing newline stripped


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"QAUTH_DATABASE_URL": "x"}, "QAUTH_SECRET_KEY"),
        ({"QAUTH_SECRET_KEY": SECRET}, "QAUTH_DATABASE_URL"),
        ({**BASE, "QAUTH_SECRET_KEY": "short"}, "at least 32"),
        ({**BASE, "QAUTH_ACCESS_TTL": "ten minutes"}, "QAUTH_ACCESS_TTL: expected a number"),
        ({**BASE, "QAUTH_COOKIE_SECURE": "maybe"}, "QAUTH_COOKIE_SECURE: expected true or false"),
        (
            {**BASE, "QAUTH_COOKIE_SECURE": "false", "QAUTH_PUBLIC_URL": "https://a.example.com"},
            "drops the __Host-",
        ),
        ({**BASE, "QAUTH_SIGNUP_MODE": "anyone"}, "signup_mode"),
        ({**BASE, "QAUTH_SECRT_KEY": "typo"}, "QAUTH_SECRT_KEY: unknown setting"),
        ({**BASE, "QAUTH_CLOCK": "x"}, "unknown setting"),
        ({**BASE, "QAUTH_SECRET_KEY_FILE": "/nonexistent/secret"}, "cannot read"),
    ],
)
def test_mistakes_are_reported_by_name(env: dict[str, str], message: str) -> None:
    with pytest.raises(SettingsError, match=message):
        Settings.from_env(env)


def test_unrelated_environment_variables_are_ignored() -> None:
    assert load(PATH="/usr/bin", HOME="/root", DATABASE_URL="ignored").config.secret_key == SECRET


def test_main_exits_with_a_clear_message_on_bad_settings(monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    from qauth_server.__main__ import main

    for key in list(__import__("os").environ):
        if key.startswith("QAUTH_"):
            monkeypatch.delenv(key)
    assert main() == 2
    assert "QAUTH_SECRET_KEY" in capsys.readouterr().err


def test_log_format_json_is_accepted_and_formats_one_object_per_line() -> None:
    import json
    import logging

    from qauth_server.app import _JsonFormatter

    assert load().log_format == "text"
    assert load(QAUTH_LOG_FORMAT="JSON").log_format == "json"
    with pytest.raises(SettingsError, match="QAUTH_LOG_FORMAT"):
        load(QAUTH_LOG_FORMAT="xml")
    record = logging.LogRecord(
        "qauth.test", logging.WARNING, __file__, 1, "hello %s", ("you",), None
    )
    line = json.loads(_JsonFormatter().format(record))
    assert (
        line["message"] == "hello you"
        and line["level"] == "warning"
        and line["logger"] == "qauth.test"
    )


def test_max_concurrency_is_optional_and_positive() -> None:  # SRV-077
    assert load().max_concurrency is None
    assert load(QAUTH_MAX_CONCURRENCY="40").max_concurrency == 40
    with pytest.raises(SettingsError, match="QAUTH_MAX_CONCURRENCY"):
        load(QAUTH_MAX_CONCURRENCY="0")


def test_json_log_format_leaves_uvicorn_logs_to_the_root_handler(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import uvicorn
    from qauth_server import __main__ as entry

    seen: dict[str, object] = {}
    monkeypatch.setattr(entry, "create_app", lambda s: object())
    monkeypatch.setattr(entry.Server, "run", lambda self: None)
    real = uvicorn.Config
    monkeypatch.setattr(uvicorn, "Config", lambda *a, **k: seen.update(k) or real(*a, **k))
    built_for = {fmt: load(QAUTH_LOG_FORMAT=fmt) for fmt in ("json", "text")}
    for fmt, expect_none in (("json", True), ("text", False)):
        built = built_for[fmt]
        monkeypatch.setattr(entry.Settings, "from_env", classmethod(lambda cls, b=built: b))
        assert entry.main() == 0
        assert (seen["log_config"] is None) is expect_none


def test_the_placeholder_secrets_of_env_example_are_refused() -> None:  # SEC-110
    with pytest.raises(SettingsError, match="placeholder"):
        load(QAUTH_SECRET_KEY="CHANGE_ME_dummy-secret-key-at-least-48-random-characters")


def test_the_placeholder_postgres_password_is_refused() -> None:  # SEC-437
    with pytest.raises(SettingsError, match="placeholder"):
        load(
            QAUTH_DATABASE_URL="postgresql+asyncpg://qauth:CHANGE_ME_dummy-postgres-password@db/qauth"
        )
    with pytest.raises(SettingsError, match="REPLICA"):
        load(QAUTH_REPLICA_DATABASE_URL="postgresql+asyncpg://qauth:CHANGE_ME_x@db/qauth")
    assert load(QAUTH_DATABASE_URL="sqlite+aiosqlite:///x.db").database_url.startswith("sqlite")


def test_compose_only_variables_from_the_shared_env_file_are_not_unknown_settings() -> (
    None
):  # REPO-033
    load(
        QAUTH_VERSION="0.2.0",
        QAUTH_IMAGE="me/qauth",
        QAUTH_SITE="auth.example.com",
        QAUTH_SUBNET="172.30.77.0/24",
        QAUTH_WEB_MEM_LIMIT="128m",
    )


def test_roles_overlay_password_keys_from_the_shared_env_file_are_not_unknown_settings() -> (
    None
):  # OPS-306
    load(QAUTH_APP_DB_PASSWORD="x" * 20, QAUTH_MAINT_DB_PASSWORD="y" * 20)


def test_help_is_answered_before_the_settings_load(monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    from qauth_server.__main__ import main

    monkeypatch.delenv(
        "QAUTH_SECRET_KEY", raising=False
    )  # OPS-316: no secret needed to read --help
    monkeypatch.setattr("sys.argv", ["qauth-server", "--help"])
    assert main() == 0
    assert "QAUTH_SECRET_KEY" in capsys.readouterr().out


def test_init_settings_default_to_nothing_and_a_blank_one_is_not_set() -> None:
    s = load(QAUTH_INIT_ADMIN_EMAIL="", QAUTH_INIT_ADMIN_PASSWORD="")
    assert s.init_admin_email is None and s.init_app_name is None
    assert s.init_app_scopes == ("openid", "profile", "email", "offline_access")


def test_init_settings_must_be_complete() -> None:
    s = load(
        QAUTH_OIDC_PROVIDER_ENABLED="true",
        QAUTH_PUBLIC_URL="http://localhost:8080",
        QAUTH_INIT_ADMIN_EMAIL="a@b.example",
        QAUTH_INIT_ADMIN_PASSWORD="x" * 12,
        QAUTH_INIT_APP_NAME="App",
        QAUTH_INIT_APP_REDIRECT_URIS="http://a/cb, http://b/cb",
    )
    assert s.init_app_redirect_uris == ("http://a/cb", "http://b/cb")
    with pytest.raises(SettingsError, match="QAUTH_INIT_ADMIN_PASSWORD"):
        load(QAUTH_INIT_ADMIN_EMAIL="a@b.example")
    on = {"QAUTH_OIDC_PROVIDER_ENABLED": "true", "QAUTH_PUBLIC_URL": "http://localhost:8080"}
    with pytest.raises(SettingsError, match="QAUTH_INIT_APP_ADMIN_EMAIL"):
        load(
            **on,
            QAUTH_INIT_APP_NAME="App",
            QAUTH_INIT_APP_REDIRECT_URIS="http://a/cb",
            QAUTH_INIT_APP_ADMIN_PASSWORD="x",
        )
    with pytest.raises(SettingsError, match="QAUTH_INIT_APP_NAME and QAUTH_INIT_APP_REDIRECT_URIS"):
        load(**on, QAUTH_INIT_APP_NAME="App")
    with pytest.raises(SettingsError, match="unknown setting"):
        load(QAUTH_INIT_APP_NAMES="typo")


def test_an_init_app_needs_the_openid_provider_on() -> None:
    with pytest.raises(SettingsError, match="QAUTH_OIDC_PROVIDER_ENABLED"):
        load(QAUTH_INIT_APP_NAME="App", QAUTH_INIT_APP_REDIRECT_URIS="http://a/cb")


ADMIN_URL = "postgresql+asyncpg://admin:s3cret@db:5432/postgres"
PROVISION = {"QAUTH_DB_PROVISION": "true", "QAUTH_DB_ADMIN_URL": ADMIN_URL}


def test_database_provisioning_is_off_by_default_and_a_blank_admin_url_is_not_set() -> None:
    s = load()
    assert s.db_provision is False and s.db_admin_url is None
    assert load(QAUTH_DB_ADMIN_URL="   ").db_admin_url is None


def test_database_provisioning_takes_the_login_password_and_database_from_the_database_url() -> (
    None
):
    from qauth_server.settings import provision_target

    s = load(**PROVISION)
    assert (s.db_provision, s.db_admin_url) == (True, ADMIN_URL)
    assert provision_target(s.database_url) == ("u", "p", "qauth")
    # a password with characters that need escaping in a URL is read back as it was typed
    assert provision_target("postgresql+asyncpg://qauth:p%40ss%3Aw%2Fx@db/qauth_2") == (
        "qauth",
        "p@ss:w/x",
        "qauth_2",
    )


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"QAUTH_DB_PROVISION": "true"}, "needs QAUTH_DB_ADMIN_URL"),
        ({"QAUTH_DB_PROVISION": "maybe"}, "expected true or false"),
        ({"QAUTH_DB_PROVISIONS": "true"}, "unknown setting"),
        ({"QAUTH_DATABASE_URL": "postgresql+asyncpg://u@db/qauth"}, "has no password"),
        ({"QAUTH_DATABASE_URL": "postgresql+asyncpg://:p@db/qauth"}, "has no login"),
        ({"QAUTH_DATABASE_URL": "postgresql+asyncpg://u:p@db"}, "has no database name"),
        ({"QAUTH_DATABASE_URL": "postgresql+asyncpg://u:p@db/my-db"}, "database name .*letters"),
        ({"QAUTH_DATABASE_URL": 'postgresql+asyncpg://u";drop:p@db/qauth'}, "login .*letters"),
        ({"QAUTH_DATABASE_URL": "postgresql+asyncpg://u:p@db/1db"}, "database name .*letters"),
        ({"QAUTH_DATABASE_URL": "sqlite+aiosqlite:///x.db"}, "needs Postgres"),
        ({"QAUTH_DB_ADMIN_URL": "postgresql://a:b@db/postgres"}, r"postgresql\+asyncpg://"),
        ({"QAUTH_DB_ADMIN_URL": "postgresql+asyncpg://db/postgres"}, "names no login"),
        ({"QAUTH_DB_ADMIN_URL": "not a url"}, "not a database URL"),
        ({"QAUTH_DB_ADMIN_URL": "postgresql+asyncpg://a:CHANGE_ME_x@db/postgres"}, "placeholder"),
    ],
)
def test_database_provisioning_mistakes_are_reported_by_name(
    env: dict[str, str], message: str
) -> None:
    with pytest.raises(SettingsError, match=message):
        load(**{**PROVISION, **env} if "QAUTH_DB_PROVISION" not in env else env)


def test_a_provisioning_mistake_never_prints_the_password() -> None:
    with pytest.raises(SettingsError) as excinfo:
        load(**PROVISION, QAUTH_DATABASE_URL="postgresql+asyncpg://u:Sup3rSecret@db/my-db")
    assert "Sup3rSecret" not in str(excinfo.value)
    with pytest.raises(SettingsError) as excinfo:
        load(**PROVISION, QAUTH_DATABASE_URL="not a url Sup3rSecret")
    assert "Sup3rSecret" not in str(excinfo.value)


def test_the_pages_copy_ignores_database_provisioning() -> None:
    s = Settings.from_env({"QAUTH_ROLE": "web", "QAUTH_API_URL": "http://api:8080", **PROVISION})
    assert s.db_provision is False and s.db_admin_url is None


def test_the_admin_url_can_come_from_a_file_and_stays_out_of_repr(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "admin-url"
    path.write_text(ADMIN_URL + "\n")
    s = load(QAUTH_DB_PROVISION="true", QAUTH_DB_ADMIN_URL_FILE=str(path))
    assert s.db_admin_url == ADMIN_URL
    assert "s3cret" not in repr(s)


def test_an_admin_url_left_set_while_provisioning_is_off_is_kept_so_the_server_can_say_so() -> None:
    s = load(QAUTH_DB_ADMIN_URL=ADMIN_URL)
    assert s.db_provision is False and s.db_admin_url == ADMIN_URL


def test_every_name_in_env_example_is_a_setting_the_server_accepts() -> None:
    """The api container gets the whole .env (env_file), and the server refuses a QAUTH_ name it does not know:
    so each one .env.example mentions, set or commented out, must be known, and every name in it carries the prefix
    that keeps it from clashing with another product's .env."""
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parents[2] / ".env.example").read_text()
    env: dict[str, str] = {}
    for line in text.splitlines():
        found = re.match(r"^#? ?([A-Z][A-Z0-9_]*)=(\S*)", line)
        if found:
            env[found.group(1)] = found.group(2)
    assert env, "no settings found in .env.example"
    assert [k for k in env if not k.startswith("QAUTH_")] == []
    env.update(QAUTH_SECRET_KEY=SECRET, QAUTH_DATABASE_URL=BASE["QAUTH_DATABASE_URL"])
    env["QAUTH_METRICS_TOKEN"] = "m" * 40
    env = {
        k: ("x" * 40 if "CHANGE_ME" in v else v) for k, v in env.items()
    }  # the server refuses the placeholders
    Settings.from_env({k: v for k, v in env.items() if v != ""})
