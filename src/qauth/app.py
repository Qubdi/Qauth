# SPDX-License-Identifier: Apache-2.0
"""The `Qauth` object: one place that wires configuration, stores and services together."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from .accounts import Accounts, Invitations
from .apitokens import ApiTokens
from .app_events import AppEvents
from .audit import NO_CONTEXT, AuditWriter
from .audit_retention import AuditRetention
from .authz import Rbac
from .breach import BreachChecker, HibpChecker
from .config import QauthConfig, RequestContext
from .credentials import Credentials
from .crypto import KeyedHasher, SecretBox
from .domains import DomainService
from .email import EmailService, Mailer
from .errors import WeakPassword
from .events import EventBus
from .impersonation import Impersonation
from .introspection import Introspection
from .invalidation import KEYS, ORIGINS, ROLES, Invalidation
from .key_rotation import KeyRotation
from .keys import KeyStore
from .mfa import Mfa
from .oidc_provider import OidcProvider
from .ops import Ops
from .passkeys import Passkeys
from .passwords import PasswordHasher, PasswordPolicy
from .principal import Principal
from .privacy import Privacy
from .project_mfa import ProjectMfaService
from .projects import ProjectService
from .rbac import PermissionRegistry
from .realms import RealmService
from .recovery import Recovery
from .reports import ReportService
from .risk import RiskService
from .scim import Scim
from .secret_rotation import SecretRotation
from .sessions import Sessions
from .signup import SignupService
from .sinks import AuditSinks
from .sso import SsoService
from .stepup import StepUp
from .stores.factory import Stores, build_stores


def _guarded(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        session = kwargs.get("session") or (args[0] if args else None)
        if isinstance(session, AsyncSession) and session.sync_session.expire_on_commit:
            raise RuntimeError(
                "qauth commits inside its operations, so the AsyncSession must be created with "
                "expire_on_commit=False (async_sessionmaker(engine, expire_on_commit=False))."
            )
        return await fn(*args, **kwargs)

    return wrapper


def _guard_service(service: object) -> None:
    """Wrap every public coroutine method that takes a `session`, so a misconfigured session
    fails with a clear message instead of a confusing lazy-load error."""
    for name in dir(service):
        if name.startswith("_"):
            continue
        method = getattr(service, name)
        if not inspect.iscoroutinefunction(method):
            continue
        if "session" in inspect.signature(method).parameters:
            setattr(service, name, _guarded(method))


class Qauth:
    def __init__(
        self,
        config: QauthConfig,
        *,
        stores: Stores | None = None,
        events: EventBus | None = None,
        registry: PermissionRegistry | None = None,
        hasher: PasswordHasher | None = None,
        mailer: Mailer | None = None,
        breach_checker: BreachChecker | None = None,
    ) -> None:
        self.config = config
        self.breach_checker = breach_checker or (
            HibpChecker() if config.breached_password_check else None
        )
        # set by the HTTP layer: where this instance lives as an OIDC issuer, how to open a session
        # outside a request (for logout notices), and (tests) how to reach clients
        self.auth_prefix = "/auth"  # the web kit sets the prefix it is mounted at
        self.oidc_issuer = (config.public_url or "").rstrip("/") + "/auth/oidc"
        self.session_factory: Any = None
        self.replica_status: Any = None  # set by the server when it has a read replica: () -> dict
        self.oidc_http: Any = None
        self.mailer = mailer  # injected mailer (tests, custom providers); else SMTP settings
        self.clock = config.clock
        self.stores = stores or build_stores(
            config.redis_url,
            prefix=config.redis_prefix,
            revocation_ttl=config.revocation_cache_ttl,
            cooldown=config.redis_cooldown,
            timeout=config.redis_timeout,
        )
        self.events = events or EventBus()
        self.registry = registry or PermissionRegistry()
        self.hasher = hasher or PasswordHasher()
        self.policy = PasswordPolicy(
            min_length=config.password_min_length,
            require_capital=config.password_require_capital,
            require_number=config.password_require_number,
            require_symbol=config.password_require_symbol,
            block_common=config.password_block_common,
        )
        self.box = SecretBox(config.secret_key, config.secret_key_previous)
        self.keyed = KeyedHasher(config.secret_key, config.secret_key_previous)
        self.keys = KeyStore(self.box, config.issuer, self.clock)
        self.invalidation = Invalidation(self)
        self.keys.on_change = lambda: self.invalidation.announce(KEYS)
        self.invalidation.on(KEYS, self.keys.forget)
        self.key_rotation = KeyRotation(self)
        self.secret_rotation = SecretRotation(self)
        self.app_events = AppEvents(self)
        self.audit_retention = AuditRetention(self)
        self.audit = AuditWriter(config.product, self.keyed, self.clock)
        self.email = EmailService(self)
        self.accounts = Accounts(self)
        self.invitations = Invitations(self)
        self.sessions = Sessions(self)
        self.credentials = Credentials(self)
        self.mfa = Mfa(self)
        self.stepup = StepUp(self)
        self.rbac = Rbac(self)
        self.invalidation.on(ROLES, self.rbac.forget_roles)
        self.api_tokens = ApiTokens(self)
        self.recovery = Recovery(self)
        self.sinks = AuditSinks(self)
        self.privacy = Privacy(self)
        self.ops = Ops(self)
        self.impersonation = Impersonation(self)
        self.sso = SsoService(self)
        self.introspection = Introspection(self)
        self.passkeys = Passkeys(self)
        self.oidc = OidcProvider(self)
        self.projects = ProjectService(self)
        self.invalidation.on(ORIGINS, self.projects.forget_origins)
        self.realms = RealmService(self)
        self.project_mfa = ProjectMfaService(self)
        self.signup = SignupService(self)
        self.domains = DomainService(self)
        self.reports = ReportService(self)
        self.scim = Scim(self)
        self.risk = RiskService(self)
        for service in (
            self.accounts,
            self.invitations,
            self.sessions,
            self.credentials,
            self.mfa,
        ):
            _guard_service(service)

    async def authenticate(
        self, session: AsyncSession, bearer: str, *, ctx: RequestContext = NO_CONTEXT
    ) -> Principal:
        """One entry point for `Authorization: Bearer ...`: an API token or a session access
        token. Raises InvalidToken for anything else."""
        if self.api_tokens.looks_like_token(bearer):
            return await self.api_tokens.authenticate(session, bearer, ctx=ctx)
        return await self.sessions.authenticate(session, bearer)

    async def unauthenticated_failure(
        self, session: AsyncSession, kind: str, ctx: RequestContext
    ) -> str | None:
        """For a failure anyone on the internet can cause (a bad callback, a bad token request):
        how much to write to the audit log. Each address gets a budget per window, so a flood
        cannot fill the table. Returns None (write nothing), "marker" (write one row saying
        that more failures follow), or "record" (write the row as usual)."""
        cfg = self.config
        count = await self.stores.throttle.hit(
            session,
            f"auditfail:{kind}:{self.keyed.hash(ctx.ip_key)}",
            window=cfg.login_window,
            now=self.clock(),
        )
        budget = cfg.login_attempts * 6
        if count <= budget:
            return "record"
        return "marker" if count == budget + 1 else None

    async def check_password(
        self, password: str, email: str = "", *, policy: PasswordPolicy | None = None
    ) -> None:
        """The rules (the instance's, or `policy` when a project's demands were added), then (when
        switched on) the breached-password check. Raises WeakPassword with the broken rule ids,
        `breached` among them."""
        broken = (policy or self.policy).check(password, email)
        if not broken and self.breach_checker and await self.breach_checker.is_breached(password):
            broken = ["breached"]
        if broken:
            raise WeakPassword(broken)
