# SPDX-License-Identifier: Apache-2.0
"""qauth: embedded identity module (registration, sessions, MFA, RBAC, audit, API tokens)."""

from .app import Qauth
from .authz import INSTANCE, Scope
from .config import QauthConfig, RequestContext
from .errors import AuthError
from .principal import Principal

__version__ = "0.1.0"
__all__ = [
    "INSTANCE",
    "AuthError",
    "Principal",
    "Qauth",
    "QauthConfig",
    "RequestContext",
    "Scope",
    "__version__",
]
