# SPDX-License-Identifier: Apache-2.0
"""qauth: embedded identity module (registration, sessions, MFA, RBAC, audit, API tokens)."""

from .app import Qauth
from .config import QauthConfig, RequestContext
from .errors import AuthError
from .principal import Principal

__version__ = "0.1.0"
__all__ = ["AuthError", "Principal", "Qauth", "QauthConfig", "RequestContext", "__version__"]
