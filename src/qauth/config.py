# SPDX-License-Identifier: Apache-2.0
"""Configuration and request context."""

from __future__ import annotations

import ipaddress
import logging
import math
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

log = logging.getLogger("qauth.config")


def utcnow() -> datetime:
    return datetime.now(UTC)


def _check_rp_id(rp_id: str, host: str) -> None:
    """A WebAuthn rp_id must be the origin's host or a parent domain of it (SRV-053)."""
    if not rp_id or rp_id != rp_id.strip().lower() or "/" in rp_id or ":" in rp_id:
        raise ValueError("webauthn_rp_id must be a bare lowercase host name")
    if host != rp_id and not host.endswith("." + rp_id):
        raise ValueError("webauthn_rp_id must be the host of the origin or a parent domain of it")


def _check_webauthn_origin(origin: str, rp_id: str | None) -> None:
    parts = urlsplit(origin)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("webauthn_origin must be an http(s) origin such as https://example.com")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("webauthn_origin must be an origin only (no path, query or fragment)")
    if rp_id is not None:
        _check_rp_id(rp_id, parts.hostname)


def _check_public_url(url: str) -> None:
    """Links in emails and the SSO callback are built from this: an https origin (plain http
    only for a machine's own loopback address, for development)."""
    parts = urlsplit(url)
    try:
        host = parts.hostname
    except ValueError:
        host = None
    if parts.scheme not in {"http", "https"} or not host or parts.username or parts.password:
        raise ValueError("public_url must be an origin such as https://app.example.com")
    if parts.query or parts.fragment:
        raise ValueError("public_url must not carry a query or a fragment")
    if parts.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("public_url must use https (http is allowed only for localhost)")


def _check_link_url(name: str, url: str) -> None:
    """A page link shown to people (privacy policy, terms): an absolute https URL, no credentials
    (plain http only for a machine's own loopback address, for development)."""
    parts = urlsplit(url)
    try:
        host = parts.hostname
    except ValueError:
        host = None
    if parts.scheme not in {"http", "https"} or not host or parts.username or parts.password:
        raise ValueError(f"{name} must be an absolute URL such as https://example.com/privacy")
    if parts.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError(f"{name} must use https (http is allowed only for localhost)")
    if len(url) > 500:
        raise ValueError(f"{name} must be at most 500 characters")


# numbers that make no sense at zero or below (a zero lifetime or limit locks everyone out)
_POSITIVE = (
    "max_body_bytes",
    "access_ttl",
    "refresh_ttl",
    "idle_timeout",
    "login_attempts",
    "login_window",
    "account_ceiling_multiplier",
    "lockout_seconds",
    "known_address_days",
    "rate_limit_per_minute",
    "mfa_attempts",
    "redeem_attempts",
    "mfa_ticket_ttl",
    "step_up_ttl",
    "invite_ttl_days",
    "password_min_length",
    "verify_token_hours",
    "reset_token_minutes",
    "outbox_max_attempts",
    "outbox_send_timeout",
    "impersonation_ttl",
    "oidc_code_ttl",
    "oidc_id_token_ttl",
    "oidc_refresh_ttl",
    "audit_retention_days",
    "expired_retention_days",
)
_MAX_SECONDS = 10 * 365 * 24 * 3600
_MAX_DAYS = 3650
_SECONDS_FIELDS = (
    "access_ttl",
    "refresh_ttl",
    "idle_timeout",
    "login_window",
    "lockout_seconds",
    "session_max_age",
    "refresh_grace",
)
_DAYS_FIELDS = (
    "known_address_days",
    "mfa_grace_days",
    "password_max_age_days",
    "api_token_max_days",
    "unverified_account_days",
)
_NOT_NEGATIVE = (
    "sink_commit_lag_seconds",
    "key_activation_delay",
    "password_hash_concurrency",
    "public_config_cache_seconds",
    "refresh_grace",
    "refresh_grace_max_replays",
    "refresh_used_history",
    "last_seen_interval",
    "mfa_grace_days",
    "revocation_cache_ttl",
    "redis_cooldown",
    "password_history",
    "sso_clock_leeway",
)


@dataclass
class QauthConfig:
    # `secret_key` encrypts MFA secrets and signing keys at rest and keys the failed-login hashes.
    # Keep it stable and secret. Losing it makes MFA secrets and stored keys unreadable.
    secret_key: str
    # While rotating `secret_key` (see docs/CONFIGURATION.md, "Rotating the secret key"): the key it
    # replaces. Values written under either can be read; new ones are written under `secret_key`.
    secret_key_previous: str | None = None
    issuer: str = "qauth"
    product: str = "app"

    signup_mode: str = "invite_only"  # "invite_only" | "open" | "closed"
    setup_token: str | None = None  # required for the bootstrap call when set
    # without a setup_token the first caller to reach `POST /auth/bootstrap` would become the
    # admin, so that call is refused unless this is switched on (create the admin with the CLI)
    allow_open_bootstrap: bool = False

    access_ttl: int = 600  # seconds
    refresh_ttl: int = 30 * 86400
    idle_timeout: int = 14 * 86400
    session_max_age: int | None = 90 * 86400  # absolute: a session ends this long after sign-in
    refresh_grace: int = 10  # seconds a just-rotated refresh token may be replayed
    refresh_grace_max_replays: int = 3
    # SEC-227: used refresh tokens are kept (per sign-in, and per app for an app's own) so that a copy
    # replayed long after it was rotated is still recognised and withdraws the sign-in; this many of
    # the most recent ones stay, the older are dropped. Rows past their own expiry go in maintenance.
    refresh_used_history: int = 50
    last_seen_interval: int = 300
    max_sessions: int | None = None  # None = unlimited

    password_min_length: int = 12
    # What a password must contain. A project can switch more of these on for itself, never off.
    password_require_capital: bool = True
    password_require_number: bool = True
    password_require_symbol: bool = True
    password_block_common: bool = True  # refuse the passwords on the shipped common list

    login_attempts: int = 10  # per account+address inside `login_window`
    login_window: int = 300
    account_ceiling_multiplier: int = 5  # per account across all addresses
    lockout_seconds: int = 900
    known_address_days: int = 30
    rate_limit_per_minute: int = 30  # per address, any outcome
    mfa_attempts: int = 5
    redeem_attempts: int = 10  # invitation redemptions per address per window

    mfa_required_roles: frozenset[str] = frozenset({"owner", "admin"})
    mfa_admins_required: bool = True  # instance admins and mfa_required_roles holders
    mfa_grace_days: int = 7
    totp_issuer: str = "Qauth"
    mfa_ticket_ttl: int = 300

    step_up_ttl: int = 300
    invite_ttl_days: int = 7
    api_token_prefix: str = "q"
    max_body_bytes: int = 1_048_576  # largest request body the auth routes read (413 above it)
    api_token_max_days: int | None = 365  # longest life of a new API token (None = up to 10 years)

    redis_url: str | None = None  # optional; Postgres stays the source of truth
    redis_prefix: str = "qauth:"
    revocation_cache_ttl: int = 60  # seconds, only used with Redis
    redis_cooldown: float = 5.0  # seconds to skip Redis after a failure
    redis_timeout: float = 2.0  # seconds to connect to Redis, and to wait for each answer

    # Proxies whose X-Forwarded-For header is believed (IP addresses or CIDR ranges). With none,
    # the socket address is used, so a client cannot choose its own "address".
    trusted_proxies: tuple[str, ...] = ()
    # accept requests that carry no client address (a unix socket); they share one rate-limit key
    allow_unknown_client_address: bool = False
    # a header a trusted proxy sets to the client's country (for example `CF-IPCountry` behind
    # Cloudflare): it makes a sign-in from a new country unusual. Unset: country is not looked at.
    # Set it only behind a proxy that overwrites the header, or a client could choose its country.
    country_header: str | None = None

    # Email (all optional; without SMTP the email flows are simply unavailable)
    public_url: str | None = None  # base of links in emails, e.g. https://app.example.com
    # PRIV-305: shown as links on the sign-in and sign-up pages when set
    privacy_url: str | None = None
    terms_url: str | None = None
    require_verified_email: bool = False  # off by default so enabling SMTP later locks nobody out
    send_alerts: bool = True  # "password changed", "MFA removed", "new sign-in address"
    verify_token_hours: int = 24
    reset_token_minutes: int = 60
    outbox_max_attempts: int = 6
    # Sinks deliver only events older than this, so one written by a slow transaction that commits
    # after a later one is not skipped (the log is read by id).
    sink_commit_lag_seconds: int = 10
    # SRV-025 (Postgres, opt-in): audit sinks also wait for the oldest other open transaction in the
    # database, so a slow transaction cannot have its events skipped. A transaction that stays open
    # for hours holds delivery back. Needs the database user to see other sessions in
    # pg_stat_activity (same role, or pg_read_all_stats), and the app and database clocks to agree.
    sink_hold_for_open_transactions: bool = False
    # How long a message claimed by a sender may stay "sending" before it is queued again
    # (a crashed worker leaves it so).
    outbox_send_timeout: int = 600

    breached_password_check: bool = False  # ask Have I Been Pwned (k-anonymity); needs network
    # with the check on: a password that has since appeared in a breach is noticed at sign-in, at
    # most this often per person, and the person must choose a new one (0: never at sign-in)
    breach_recheck_hours: int = 24
    password_history: int = 0  # refuse reusing the last N passwords (0 = only the current one)
    password_max_age_days: int | None = None  # force a change after this long (None = never)

    impersonation_enabled: bool = False  # admins signing in as a user, for support
    impersonation_ttl: int = 1800  # hard limit in seconds; no refresh

    sso_link_by_email: bool = True  # link an IdP login to an existing account by verified email
    dns_servers: tuple[
        str, ...
    ] = ()  # resolvers for domain ownership checks (default: the system's)
    domain_recheck_hours: int = 24  # how often a verified email domain is checked again
    allow_private_idp: bool = False  # let an identity provider live on a private address
    allow_private_smtp: bool = False  # let a project's own SMTP server be on a private address
    sso_clock_leeway: int = 60  # seconds of clock difference tolerated on identity tokens

    webauthn_rp_name: str = "Qauth"  # shown by the browser when asking for a security key
    webauthn_rp_id: str | None = None  # defaults to the host of `public_url`
    webauthn_origin: str | None = None  # defaults to the origin of `public_url`

    # Products in other languages ask "is this token still good?" with this shared secret
    # (`POST /auth/introspect`). Unset = the endpoint does not exist.
    introspection_secret: str | None = None

    # Provider mode ("one login for several products"): this instance becomes an OpenID Connect
    # provider that other products sign in against. Off by default; clients are added by an admin.
    oidc_provider_enabled: bool = False
    oidc_code_ttl: int = 60  # seconds an authorization code lives
    oidc_id_token_ttl: int = 300
    oidc_refresh_ttl: int = 30 * 86400  # an app's refresh token lives this long after its last use

    # SRV-341: a new signing key is published at once but signs only after this many seconds, so
    # every copy has it in its key set before a token carries its id (copies re-read keys every
    # 60 s). 0 signs with a new key at once; a single copy does not need the wait.
    key_activation_delay: int = 65
    # SRV-076: password hashes (argon2) running at once in this process; the rest wait up to 5 s,
    # then the request gets a 503. Each needs tens of MiB, so keep it near the number of cores.
    password_hash_concurrency: int = 4
    # SRV-072: the sign-in page's public settings (`GET /auth/config`) are kept this many seconds per
    # app, so anonymous page loads do not each run about eight queries. A settings change shows
    # within this time on each copy; 0 turns the cache off.
    public_config_cache_seconds: int = 5
    audit_retention_days: int = 365
    # how long a dead session, used or expired email token, API token or invitation is kept
    # before housekeeping deletes it (kept briefly so support can still see what happened)
    expired_retention_days: int = 30
    # PRIV-301: housekeeping erases an account that signed itself up, never verified its address and
    # never signed in, once it is this old. None (the default) keeps them, as before.
    unverified_account_days: int | None = None
    allow_private_webhooks: bool = False  # let the audit webhook reach private network addresses
    clock: Callable[[], datetime] = field(default=utcnow, repr=False)

    def __post_init__(self) -> None:
        if len(self.secret_key) < 32:
            raise ValueError("secret_key must be at least 32 characters")
        if self.secret_key_previous is not None:
            if len(self.secret_key_previous) < 32:
                raise ValueError("secret_key_previous must be at least 32 characters")
            if self.secret_key_previous == self.secret_key:
                raise ValueError("secret_key_previous must differ from secret_key")
        if self.introspection_secret is not None and len(self.introspection_secret) < 32:
            raise ValueError("introspection_secret must be at least 32 characters")
        if self.setup_token is not None and len(self.setup_token) < 32:
            raise ValueError("setup_token must be at least 32 characters")
        if self.password_min_length < 8:
            raise ValueError("password_min_length must be at least 8")
        if self.public_url is not None:
            _check_public_url(self.public_url)
        if self.privacy_url is not None:
            _check_link_url("privacy_url", self.privacy_url)
        if self.terms_url is not None:
            _check_link_url("terms_url", self.terms_url)
        if self.oidc_provider_enabled and self.public_url is None:
            # SRV-361: the issuer and discovery URLs are built from public_url
            raise ValueError("oidc_provider_enabled requires public_url")
        if self.webauthn_origin is not None:
            _check_webauthn_origin(self.webauthn_origin, self.webauthn_rp_id)
        elif self.webauthn_rp_id is not None and self.public_url is not None:
            host = urlsplit(self.public_url).hostname or ""
            _check_rp_id(self.webauthn_rp_id, host)
        if self.signup_mode not in {"invite_only", "open", "closed"}:
            raise ValueError("signup_mode must be 'invite_only', 'open' or 'closed'")
        for proxy in self.trusted_proxies:
            try:
                network = ipaddress.ip_network(proxy, strict=False)
            except ValueError:
                raise ValueError(
                    f"trusted_proxies: {proxy!r} is not an IP address or CIDR range"
                ) from None
            if network.prefixlen == 0:
                log.warning(
                    "trusted_proxies contains %s: every client may then choose its own address "
                    "with X-Forwarded-For",
                    proxy,
                )
        for name in _POSITIVE:
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")
        for name in ("redis_timeout", "redis_cooldown"):
            if not math.isfinite(getattr(self, name)):
                raise ValueError(f"{name} must be a finite number")
        if self.redis_timeout <= 0:
            raise ValueError("redis_timeout must be greater than 0")
        for name in _NOT_NEGATIVE:
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must not be negative")
        if 0 < self.idle_timeout <= self.last_seen_interval:
            raise ValueError("last_seen_interval must be less than idle_timeout")
        # a huge integer would start fine and then overflow a timestamp at the first login
        for name in _SECONDS_FIELDS:
            value = getattr(self, name)
            if value is not None and value > _MAX_SECONDS:
                raise ValueError(f"{name} must be at most {_MAX_SECONDS} seconds (ten years)")
        for name in _DAYS_FIELDS:
            value = getattr(self, name)
            if value is not None and value > _MAX_DAYS:
                raise ValueError(f"{name} must be at most {_MAX_DAYS} days (ten years)")
        for name in (
            "session_max_age",
            "max_sessions",
            "password_max_age_days",
            "api_token_max_days",
            "unverified_account_days",
        ):
            value = getattr(self, name)
            if value is not None and value < 1:
                raise ValueError(f"{name} must be at least 1 (or unset)")

    @staticmethod
    def generate_secret() -> str:
        return secrets.token_urlsafe(48)


@dataclass(frozen=True)
class RequestContext:
    """What the library needs to know about the caller of one request."""

    ip: str = ""
    user_agent: str = ""
    request_id: str = ""
    device: str = ""  # the browser's device cookie (or the id a client sends): "" when it has none
    country: str = ""  # two letters, from the proxy's header, when one is configured

    @property
    def ip_key(self) -> str:
        """The address as a rate-limit key: an IPv6 client is keyed by its /64 (one customer owns
        a whole /64, so per-address keys would be unlimited); no address at all shares one key."""
        try:
            address = ipaddress.ip_address(self.ip)
        except ValueError:
            return self.ip or "unknown"
        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped is not None:
                return str(address.ipv4_mapped)
            return str(ipaddress.ip_network((address, 64), strict=False))
        return str(address)
