# SPDX-License-Identifier: Apache-2.0
"""qauth as an OpenID Connect provider ("one login for several products"). Off by default.

Authorization code flow with PKCE (S256, required for every client). Clients are registered by an
admin with exact redirect URIs. Tokens are signed with the same Ed25519 keys as everything else
(`id_token_signing_alg_values_supported: ["EdDSA"]`). The ID token says who the person is (`sub`, email, name) and nothing about what they may do:
each product keeps its own roles, keyed on `sub`.

A product opens its own session after verifying the ID token. One that wants to stay signed in
past the short access token asks for the `offline_access` scope (and its client is allowed it) and
gets a refresh token: it is bound to the sign-in it came from, lives while that session does, is
replaced on every use, and is withdrawn if one is used twice. A product can end its session here
(RP-initiated logout: `end_session_endpoint`) and withdraw a refresh token (`revocation_endpoint`).
"""

from __future__ import annotations

import base64
import logging
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..errors import AuthError

log = logging.getLogger(__name__)
SCOPES = ("openid", "profile", "email", "offline_access")
INLINE_ERASE_LIMIT = (
    50  # an app deleted with more people than this has its pool erased by housekeeping
)
ERASE_BATCH = 50  # people erased per pool per housekeeping pass
ERASE_PREFIX = "pool-erase:"  # InstanceSetting key prefix of a queued pool erasure
RETIRED_SCOPES = ("roles",)  # an app keeps its own roles; asking for the scope is ignored
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
_VERIFIER = re.compile(r"[A-Za-z0-9\-._~]{43,128}")
ID_HINT_MAX_AGE = 86400  # an ID token is a good id_token_hint for a day
FRESH_SIGN_IN_SECONDS = (
    60  # a sign-in this young satisfies max_age and prompt=login (see authorize)
)


class OidcError(AuthError):
    """An OAuth error in the shape RFC 6749 wants: `{"error": ..., "error_description": ...}`."""

    status = 400

    def __init__(self, error: str, description: str = "", status: int = 400) -> None:
        super().__init__(error, status=status, description=description)
        self.error, self.description = error, description


@dataclass(frozen=True)
class AuthorizeResult:
    kind: str  # "redirect" | "login" | "enroll" | "upgrade" | "error"
    url: str = ""
    error: OidcError | None = None


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def valid_redirect_uri(uri: str) -> bool:
    parts = urlsplit(uri)
    if parts.fragment or parts.username or not parts.hostname or "*" in uri:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1", "::1"}
