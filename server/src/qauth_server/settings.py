# SPDX-License-Identifier: Apache-2.0
"""Settings from the environment.

Every `QauthConfig` field can be set as `QAUTH_<FIELD>` (for example `QAUTH_SECRET_KEY`,
`QAUTH_PUBLIC_URL`, `QAUTH_REDIS_URL`, `QAUTH_TRUSTED_PROXIES=10.0.0.0/8,192.168.0.0/16`). Any
variable also accepts `QAUTH_<NAME>_FILE`, which names a file holding the value (Docker secrets).
"""

from __future__ import annotations

import dataclasses
import os
import re
import types
import typing
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from qauth import QauthConfig

SERVER_ONLY = {
    "DATABASE_URL",
    "MAINTENANCE_DATABASE_URL",
    # database provisioning (dbinit.py)
    "DB_PROVISION",
    "DB_ADMIN_URL",
    "HOST",
    "PORT",
    "AUTO_MIGRATE",
    "DB_POOL_SIZE",
    "DB_MAX_OVERFLOW",
    "DB_POOL_RECYCLE",
    "DB_POOL_TIMEOUT",
    "DB_STATEMENT_TIMEOUT",
    "DB_IDLE_IN_TRANSACTION_TIMEOUT",
    "DB_CONNECT_TIMEOUT",
    "DB_STATEMENT_CACHE_SIZE",
    "BACKGROUND",
    "COOKIE_SECURE",
    "REFRESH_IN_BODY",
    "LOG_LEVEL",
    "LOG_FORMAT",
    "UI",
    "PREFIX",
    "UI_NAME",
    "UI_THEME",
    "METRICS_TOKEN",
    "REPLICATED",
    "REPLICA_DATABASE_URL",
    "REPLICA_MAX_LAG",
    "SHUTDOWN_DELAY",
    "SHUTDOWN_TIMEOUT",
    "MAX_CONCURRENCY",
    "ROLE",
    "API_URL",
    # first-start provisioning (seed.py)
    "INIT_ADMIN_EMAIL",
    "INIT_ADMIN_PASSWORD",
    "INIT_APP_NAME",
    "INIT_APP_CLIENT_ID",
    "INIT_APP_REDIRECT_URIS",
    "INIT_APP_LOGOUT_URIS",
    "INIT_APP_SCOPES",
    "INIT_APP_ADMIN_EMAIL",
    "INIT_APP_ADMIN_PASSWORD",
}
# variables docker compose and run.sh read from the same .env (REPO-033); the container gets them through
# env_file but the server has nothing to do with them, so they are not "unknown settings"
COMPOSE_ONLY = {
    "IMAGE",
    "VERSION",
    "MEM_LIMIT",
    "CPUS",
    "WEB_MEM_LIMIT",
    "WEB_CPUS",
    "SITE",
    "SUBNET",
    # the bundled database and the published port (docker-compose.yaml), prefixed so a shared .env cannot clash
    "POSTGRES_PASSWORD",
    "POSTGRES_USER",
    "POSTGRES_DB",
    "POSTGRES_HOST",
    "POSTGRES_PORT",
    "HOST_BIND_ADDRESS",
    "HOST_PORT",
    "DB_MEM_LIMIT",
    "DB_CPUS",
    "REDIS_MEM_LIMIT",
    "REDIS_CPUS",
}
# deploy/docker-compose.roles.yml: the two role passwords come from the same .env (OPS-306); the server gets them inside its URLs
COMPOSE_ONLY |= {"APP_DB_PASSWORD", "MAINT_DB_PASSWORD"}
SKIP = {"clock"}
ROLES = {
    "all",
    "api",
    "web",
}  # all: one process does both (the default); api: no pages; web: pages only, forwards the rest
# the web role needs neither a key nor a database; these stand in so the shared settings check passes
_WEB_KEY = "web-role-holds-no-key-" + "0" * 32
_WEB_DB = "postgresql+asyncpg://web-role-holds-no-database/none"
LOG_LEVELS = {"critical", "error", "warning", "info", "debug"}
TRUE, FALSE = {"1", "true", "yes", "on"}, {"0", "false", "no", "off"}


class SettingsError(ValueError):
    """The environment is wrong. The message says which variable and why."""


def _read(env: Mapping[str, str], name: str) -> str | None:
    key = f"QAUTH_{name}"
    if f"{key}_FILE" in env:
        try:
            with open(env[f"{key}_FILE"], encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError as exc:
            raise SettingsError(
                f"{key}_FILE: cannot read {env[f'{key}_FILE']}: {exc.strerror}"
            ) from exc
    return env.get(key)


def _bool(name: str, raw: str) -> bool:
    value = raw.strip().lower()
    if value in TRUE:
        return True
    if value in FALSE:
        return False
    raise SettingsError(f"QAUTH_{name}: expected true or false, got {raw!r}")


def _coerce(name: str, raw: str, annotation: object) -> object:
    """Turn a string into the type of the config field."""
    origin = typing.get_origin(annotation)
    args = [a for a in typing.get_args(annotation) if a is not type(None)]
    if origin in (typing.Union, types.UnionType):
        if raw.strip().lower() in {"", "none", "null"}:
            return None
        return _coerce(name, raw, args[0])
    if annotation is bool:
        return _bool(name, raw)
    try:
        if annotation is int:
            return int(raw)
        if annotation is float:
            return float(raw)
    except ValueError as exc:
        raise SettingsError(f"QAUTH_{name}: expected a number, got {raw!r}") from exc
    if origin in (tuple, frozenset):
        items = [part.strip() for part in raw.split(",") if part.strip()]
        return tuple(items) if origin is tuple else frozenset(items)
    return raw


def _url_password(url: str) -> str:
    """The password part of a database URL, or "" (sqlite and passwordless URLs have none)."""
    try:
        return unquote(urlsplit(url).password or "")
    except ValueError:
        return ""


# what a login or database name may be when QAuth makes it (QAUTH_DB_PROVISION): the names go into SQL as identifiers, so
# only the plain ones are accepted (the statements quote them as well)
DB_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")


def provision_target(database_url: str) -> tuple[str, str, str]:
    """The login, its password and the database that `QAUTH_DATABASE_URL` names, for QAUTH_DB_PROVISION. Raises
    SettingsError when the URL cannot say them (no password) or names something that is not a plain identifier.
    No message carries the password or the URL."""
    try:
        url = make_url(database_url)
    except ArgumentError:
        raise SettingsError("QAUTH_DATABASE_URL: not a database URL") from None
    if not url.drivername.startswith("postgresql"):
        raise SettingsError(
            "QAUTH_DB_PROVISION=true needs Postgres: QAUTH_DATABASE_URL is not a postgresql URL"
        )
    login, password, database = url.username, url.password, url.database
    for what, value in (("login", login), ("password", password), ("database name", database)):
        if not value:
            raise SettingsError(
                f"QAUTH_DB_PROVISION=true: QAUTH_DATABASE_URL has no {what}, and that is what QAuth makes"
            )
    assert login and password and database
    for what, value in (("login", login), ("database name", database)):
        if not DB_NAME.fullmatch(value):
            raise SettingsError(
                f"QAUTH_DB_PROVISION=true: the {what} in QAUTH_DATABASE_URL may only have letters, digits and "
                "underscores (up to 63, not starting with a digit)"
            )
    return login, password, database


def _check_provision(extra: dict[str, object], database_url: str) -> None:
    """QAUTH_DB_PROVISION=true needs a privileged connection to make the login and database with, and a database URL
    that says what to make. Off, QAUTH_DB_ADMIN_URL is not used (the server says so when it starts)."""
    if not extra.get("db_provision"):
        return
    admin_url = str(extra.get("db_admin_url") or "")
    if not admin_url:
        raise SettingsError(
            "QAUTH_DB_PROVISION=true needs QAUTH_DB_ADMIN_URL: a privileged connection, used once at start to make "
            'the login and the database (docs/SERVER.md, "Database provisioning")'
        )
    provision_target(database_url)
    try:
        admin = make_url(admin_url)
    except ArgumentError:
        raise SettingsError("QAUTH_DB_ADMIN_URL: not a database URL") from None
    if admin.drivername != "postgresql+asyncpg":
        raise SettingsError("QAUTH_DB_ADMIN_URL: must be a postgresql+asyncpg:// URL")
    if not admin.username:
        raise SettingsError("QAUTH_DB_ADMIN_URL: the URL names no login")


def _check_init(extra: dict[str, object], oidc_provider_enabled: bool) -> None:
    """The QAUTH_INIT_* settings go together: an address needs its password, an app needs a name and where it goes."""
    for name in list(extra):
        value = extra[name]
        if name.startswith("init_") and isinstance(value, str) and not value.strip():
            del extra[name]  # `QAUTH_INIT_X=` (empty) is the same as not set
    for who, prefix in (("administrator", "init_admin_"), ("app administrator", "init_app_admin_")):
        has_email, has_password = prefix + "email" in extra, prefix + "password" in extra
        if has_email != has_password:
            missing = "password" if has_email else "email"
            raise SettingsError(
                f"QAUTH_{(prefix + missing).upper()}: the {who} needs both an email and a password"
            )
    wants_app = any(k.startswith("init_app_") and k != "init_app_scopes" for k in extra)
    if wants_app and ("init_app_name" not in extra or not extra.get("init_app_redirect_uris")):
        raise SettingsError(
            "QAUTH_INIT_APP_NAME and QAUTH_INIT_APP_REDIRECT_URIS are both needed to make an app at start"
        )
    if wants_app and not oidc_provider_enabled:
        raise SettingsError(
            "QAUTH_INIT_APP_*: apps are registered with the OpenID provider, which is off; "
            "set QAUTH_OIDC_PROVIDER_ENABLED=true (and QAUTH_PUBLIC_URL)"
        )


@dataclass
class Settings:
    config: QauthConfig
    database_url: str
    # optional second role that may UPDATE and DELETE audit rows (erasure, retention purge), so
    # `database_url` can be INSERT and SELECT only on the audit table
    maintenance_database_url: str | None = None
    # database provisioning (dbinit.py): when true, the login and database that `database_url` names are made at start if
    # they are missing, over `db_admin_url` (a privileged connection, used once). Off by default. The URL has a password, so
    # it stays out of repr
    db_provision: bool = False
    db_admin_url: str | None = dataclasses.field(default=None, repr=False)
    host: str = "0.0.0.0"
    port: int = 8080
    auto_migrate: bool = False  # run `qauth migrate` at deploy; true is for a single instance
    db_pool_size: int = 5
    db_max_overflow: int = 10
    db_pool_recycle: int = 1800  # seconds; connections older than this are replaced
    db_pool_timeout: int = 30  # seconds to wait for a free connection
    # DB-027: Postgres cancels a statement that runs longer than this, and ends a session left idle
    # inside a transaction for longer than the second value (a stuck request holds no locks for
    # ever). Seconds; 0 turns the limit off. Migrations are exempt.
    db_statement_timeout: int = 60
    db_idle_in_transaction_timeout: int = 60
    db_connect_timeout: int = 10  # seconds to open a new connection
    # asyncpg's prepared-statement cache per connection; 0 is required behind PgBouncer in
    # transaction mode (DB-072). 100 is asyncpg's own default.
    db_statement_cache_size: int = 100
    background: bool = True
    cookie_secure: bool = True
    refresh_in_body: bool = False
    log_level: str = "info"
    log_format: str = "text"  # "json": one JSON object per log line, for log collectors
    ui: bool = True
    # all: one process serves the API and the pages; api: the API only (the pages come from a `web` copy);
    # web: the pages only, every other request is forwarded to `api_url` (no database, no secret key)
    role: str = "all"
    api_url: str | None = None  # web role: where the API service listens, e.g. http://api:8080
    prefix: str = "/auth"
    ui_name: str = "QAuth"  # shown in the page title and header
    ui_theme: str | None = None  # extra CSS (theme variables) served at /_ui/custom.css
    # a secret a scraper sends as a bearer token to read `/metrics`; unset: there is no such page
    metrics_token: str | None = None
    # this instance runs as several copies against one database (docs/SCALING.md). It makes Redis
    # mandatory (the copies share their fast state and take turns at background jobs through it)
    replicated: bool = False
    # on a stop signal the copy first answers /ready with 503 for this many seconds, so the load
    # balancer stops sending it requests, and then stops accepting; unset: 5 when replicated, else 0
    shutdown_delay: int | None = None
    # SRV-077: most requests in flight per process; beyond it the server answers 503 at once instead
    # of queueing them behind the database pool. None (the default) means four times the database pool (size plus overflow).
    max_concurrency: int | None = None
    shutdown_timeout: int = (
        25  # seconds the requests in flight get to finish once it stops accepting
    )
    # a read replica of the database for the heavy read-only admin queries (reports, the activity log, /metrics):
    # used only while its heartbeat is at most `replica_max_lag` seconds old, else the primary answers (docs/SCALING.md)
    replica_database_url: str | None = None
    replica_max_lag: int = 5
    # first-start provisioning (seed.py): what a deployment wants to exist, made at start when it is missing. The instance
    # administrator, and one app (its id may be chosen) with its first administrator. Nothing here changes what exists.
    init_admin_email: str | None = None
    init_admin_password: str | None = None
    init_app_name: str | None = None
    init_app_client_id: str | None = None
    init_app_redirect_uris: tuple[str, ...] = ()
    init_app_logout_uris: tuple[str, ...] = ()
    init_app_scopes: tuple[str, ...] = ("openid", "profile", "email", "offline_access")
    init_app_admin_email: str | None = None
    init_app_admin_password: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env
        role = (_read(env, "ROLE") or "all").strip().lower()
        if role not in ROLES:
            raise SettingsError(
                f"QAUTH_ROLE: expected one of {', '.join(sorted(ROLES))}, got {role!r}"
            )
        web = role == "web"
        hints = typing.get_type_hints(QauthConfig)
        values: dict[str, object] = {}
        for field in dataclasses.fields(QauthConfig):
            if field.name in SKIP:
                continue
            raw = _read(env, field.name.upper())
            if raw is not None:
                values[field.name] = _coerce(field.name.upper(), raw, hints[field.name])
        known = (
            {f.name.upper() for f in dataclasses.fields(QauthConfig) if f.name not in SKIP}
            | SERVER_ONLY
            | COMPOSE_ONLY
        )
        for key in env:
            if key.startswith("QAUTH_"):
                name = key[6:].removesuffix("_FILE")
                if name not in known:
                    raise SettingsError(f"{key}: unknown setting (a typo?)")
        if web:
            # the pages hold no secret: whatever a shared .env says is ignored, so the key never has to reach this service
            for name in ("secret_key", "setup_token", "introspection_secret"):
                values.pop(name, None)
            values["secret_key"] = _WEB_KEY
        elif "secret_key" not in values:
            raise SettingsError("QAUTH_SECRET_KEY (or QAUTH_SECRET_KEY_FILE) is required")
        database_url = _read(env, "DATABASE_URL") or (_WEB_DB if web else None)
        if not database_url:
            raise SettingsError("QAUTH_DATABASE_URL (or QAUTH_DATABASE_URL_FILE) is required")
        for name in ("secret_key", "setup_token", "introspection_secret"):
            if "CHANGE_ME" in str(values.get(name) or ""):  # SEC-110: the value .env.example ships
                raise SettingsError(
                    f"QAUTH_{name.upper()}: still the placeholder from .env.example; set your own secret"
                )
        for name, url in (
            ("DATABASE_URL", database_url),
            ("REPLICA_DATABASE_URL", _read(env, "REPLICA_DATABASE_URL")),
            ("MAINTENANCE_DATABASE_URL", _read(env, "MAINTENANCE_DATABASE_URL")),
            ("DB_ADMIN_URL", _read(env, "DB_ADMIN_URL")),
        ):
            if url and "CHANGE_ME" in _url_password(url):  # SEC-437: the dummy POSTGRES_PASSWORD
                raise SettingsError(
                    f"QAUTH_{name}: the password is still the placeholder from .env.example; set your own"
                )
        try:
            config = QauthConfig(**values)  # type: ignore[arg-type]
        except ValueError as exc:
            raise SettingsError(str(exc)) from exc
        extra: dict[str, object] = {"role": role}
        api_url = (_read(env, "API_URL") or "").strip().rstrip("/")
        if web:
            if not api_url.startswith(("http://", "https://")):
                raise SettingsError(
                    "QAUTH_API_URL: the web role needs the API's address, e.g. http://api:8080"
                )
            extra["api_url"] = api_url
        elif api_url:
            raise SettingsError("QAUTH_API_URL: only the web role forwards to an API")
        metrics_token = _read(env, "METRICS_TOKEN")
        if metrics_token:
            if len(metrics_token) < 32:
                raise SettingsError("QAUTH_METRICS_TOKEN: use at least 32 characters")
            extra["metrics_token"] = metrics_token
        replica_url = _read(env, "REPLICA_DATABASE_URL")
        if replica_url:
            if (
                replica_url.split(":", 1)[0].split("+", 1)[0]
                != database_url.split(":", 1)[0].split("+", 1)[0]
            ):
                raise SettingsError(
                    "QAUTH_REPLICA_DATABASE_URL: must be the same kind of database as QAUTH_DATABASE_URL"
                )
            extra["replica_database_url"] = replica_url
        maintenance_url = _read(env, "MAINTENANCE_DATABASE_URL")
        if maintenance_url:
            extra["maintenance_database_url"] = maintenance_url
        admin_url = (_read(env, "DB_ADMIN_URL") or "").strip()
        if admin_url:  # `QAUTH_DB_ADMIN_URL=` (empty) is the same as not set
            extra["db_admin_url"] = admin_url
        for attr, annotation in (
            ("host", str),
            ("db_provision", bool),
            ("port", int),
            ("auto_migrate", bool),
            ("db_pool_size", int),
            ("db_max_overflow", int),
            ("db_pool_recycle", int),
            ("db_pool_timeout", int),
            ("db_statement_timeout", int),
            ("db_idle_in_transaction_timeout", int),
            ("db_connect_timeout", int),
            ("db_statement_cache_size", int),
            ("background", bool),
            ("cookie_secure", bool),
            ("refresh_in_body", bool),
            ("log_level", str),
            ("log_format", str),
            ("ui", bool),
            ("prefix", str),
            ("ui_name", str),
            ("ui_theme", str),
            ("replicated", bool),
            ("shutdown_delay", int),
            ("shutdown_timeout", int),
            ("max_concurrency", int),
            ("replica_max_lag", int),
            ("init_admin_email", str),
            ("init_admin_password", str),
            ("init_app_name", str),
            ("init_app_client_id", str),
            ("init_app_redirect_uris", tuple[str, ...]),
            ("init_app_logout_uris", tuple[str, ...]),
            ("init_app_scopes", tuple[str, ...]),
            ("init_app_admin_email", str),
            ("init_app_admin_password", str),
        ):
            raw = _read(env, attr.upper())
            if raw is not None:
                extra[attr] = _coerce(attr.upper(), raw, annotation)
        level = str(extra.get("log_level", "info")).strip().lower()
        if level not in LOG_LEVELS:
            raise SettingsError(
                f"QAUTH_LOG_LEVEL: expected one of {', '.join(sorted(LOG_LEVELS))}, got {level!r}"
            )
        extra["log_level"] = level
        if extra.get("cookie_secure") is False and (config.public_url or "").lower().startswith(
            "https://"
        ):
            raise SettingsError(
                "QAUTH_COOKIE_SECURE=false with an https QAUTH_PUBLIC_URL drops the __Host- "
                "cookie names and HSTS; leave it true"
            )
        log_format = str(extra.get("log_format", "text")).strip().lower()
        if log_format not in {"text", "json"}:
            raise SettingsError(f"QAUTH_LOG_FORMAT: expected text or json, got {log_format!r}")
        extra["log_format"] = log_format
        for name in ("db_pool_size", "db_pool_timeout", "db_pool_recycle", "db_connect_timeout"):
            if int(extra.get(name, 1)) < 1:  # type: ignore[call-overload]
                raise SettingsError(f"QAUTH_{name.upper()}: must be at least 1")
        for name in ("db_statement_timeout", "db_idle_in_transaction_timeout"):
            if int(extra.get(name, 0)) < 0:  # type: ignore[call-overload]
                raise SettingsError(f"QAUTH_{name.upper()}: must be 0 or more")
        if int(extra.get("db_statement_cache_size", 0)) < 0:  # type: ignore[call-overload]
            raise SettingsError("QAUTH_DB_STATEMENT_CACHE_SIZE: must be 0 or more")
        prefix = str(extra.get("prefix", "/auth"))
        if prefix and (
            not prefix.startswith("/")
            or (len(prefix) > 1 and prefix.endswith("/"))
            or prefix.split("/")[1] in {"admin", "account", "_ui"}
        ):
            raise SettingsError(
                f"QAUTH_PREFIX: must start with '/', not end with '/', and not be a UI path, got {prefix!r}"
            )
        if int(extra.get("db_max_overflow", 0)) < 0:  # type: ignore[call-overload]
            raise SettingsError("QAUTH_DB_MAX_OVERFLOW: must not be negative")
        if int(extra.get("replica_max_lag", 5)) < 1:  # type: ignore[call-overload]
            raise SettingsError("QAUTH_REPLICA_MAX_LAG: must be at least 1 second")
        if "max_concurrency" in extra and int(extra["max_concurrency"]) < 1:  # type: ignore[call-overload]
            raise SettingsError("QAUTH_MAX_CONCURRENCY: must be at least 1 (or unset)")
        for name in ("shutdown_delay", "shutdown_timeout"):
            if name in extra and int(extra[name]) < 0:  # type: ignore[call-overload]
                raise SettingsError(f"QAUTH_{name.upper()}: must not be negative")
        if web:  # the pages copy has no database: whatever a shared .env says about making one is ignored
            extra.pop("db_provision", None)
            extra.pop("db_admin_url", None)
        else:
            _check_provision(extra, database_url)
            _check_init(extra, config.oidc_provider_enabled)
        if extra.get("replicated") and not web:
            if not config.redis_url:
                raise SettingsError(
                    "QAUTH_REPLICATED=true needs QAUTH_REDIS_URL: several copies share their fast "
                    "state and take turns at background jobs through Redis (docs/SCALING.md)"
                )
            if not database_url.startswith("postgresql"):
                raise SettingsError(
                    "QAUTH_REPLICATED=true needs Postgres: copies cannot share a SQLite file"
                )
            extra.setdefault("shutdown_delay", 5)
        return cls(config=config, database_url=database_url, **extra)  # type: ignore[arg-type]
