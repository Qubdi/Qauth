# SPDX-License-Identifier: Apache-2.0
"""qauth: the code of the QAuth sign-in service (accounts, sessions, MFA, audit, API tokens). Built into
the qauth-server image; not published, so its Python API can change in any release."""

from .app import Qauth
from .authz import INSTANCE, Scope
from .config import QauthConfig, RequestContext
from .errors import AuthError
from .principal import Principal

__version__ = "1.0.1"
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
