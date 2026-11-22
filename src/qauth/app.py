# SPDX-License-Identifier: Apache-2.0
"""The `Qauth` object: one place that wires configuration, stores and services together."""

from __future__ import annotations

from .accounts import Accounts, Invitations
from .audit import AuditWriter
from .config import QauthConfig
from .credentials import Credentials
from .crypto import KeyedHasher, SecretBox
from .events import EventBus
from .keys import KeyStore
from .passwords import PasswordHasher, PasswordPolicy
from .rbac import PermissionRegistry
from .sessions import Sessions
from .stores.factory import Stores, build_stores


class Qauth:
    def __init__(
        self,
        config: QauthConfig,
        *,
        stores: Stores | None = None,
        events: EventBus | None = None,
        registry: PermissionRegistry | None = None,
        hasher: PasswordHasher | None = None,
    ) -> None:
        self.config = config
        self.clock = config.clock
        self.stores = stores or build_stores(
            config.redis_url,
            prefix=config.redis_prefix,
            revocation_ttl=config.revocation_cache_ttl,
            cooldown=config.redis_cooldown,
        )
        self.events = events or EventBus()
        self.registry = registry or PermissionRegistry()
        self.hasher = hasher or PasswordHasher()
        self.policy = PasswordPolicy(min_length=config.password_min_length)
        self.box = SecretBox(config.secret_key)
        self.keyed = KeyedHasher(config.secret_key)
        self.keys = KeyStore(self.box, config.issuer, self.clock)
        self.audit = AuditWriter(config.product, self.keyed, self.clock)
        self.accounts = Accounts(self)
        self.invitations = Invitations(self)
        self.sessions = Sessions(self)
        self.credentials = Credentials(self)
