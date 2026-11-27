# SPDX-License-Identifier: Apache-2.0
"""OpenID Connect sign-in (authorization code flow with PKCE) and back-channel logout.

qauth is the OIDC *client*: a person signs in at a company identity provider (Keycloak, Okta, Entra,
Google, ...). It stays invite-only: a login succeeds only for an existing account (linked by the
IdP's subject, or by a verified email) or while redeeming a valid invitation. SSO accounts have no
password, and the IdP owns their second factor.

Every check below is explicit on purpose: `state` bound to the browser, `nonce`, PKCE, issuer,
audience, an algorithm whitelist (never `none` or HMAC), signature by the IdP's published key, and
expiry. Any failure gives the caller the same generic error, and the reason goes to the audit log.
"""

from __future__ import annotations

import base64
import re
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..errors import AuthError
from ..identity.sessions import TokenPair
from ..models import (
    INSTANCE_REALM_ID,
)

ALLOWED_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA")
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
PASSWORD_LOGIN_SETTING = "password_login"
DISCOVERY_TTL, JWKS_TTL = 3600.0, 600.0
DISCOVERY_FAILURE_TTL = 10.0  # SRV-067: a down IdP is not asked again for this long
MAX_IDP_RESPONSE = 256 * 1024  # bytes read from an identity provider before giving up
_SLUG = re.compile(r"[a-z][a-z0-9-]{1,47}")


class SsoFailed(AuthError):
    """Any problem with a single sign-on attempt. The reason is audited, never shown."""

    code = "sso_failed"
    status = 400


class SsoNotInvited(AuthError):
    code = "sso_not_invited"
    status = 403


@dataclass(frozen=True)
class SsoResult:
    kind: str  # "login" | "step_up" | "link"
    redirect_to: str
    tokens: TokenPair | None = None


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def safe_next(value: str | None) -> str:
    """Only a path on this site (no open redirect): starts with one slash, no scheme, no `//`."""
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return "/"
    if urlsplit(value).scheme or urlsplit(value).netloc or "\n" in value or "\r" in value:
        return "/"
    return value[:500]


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    return (
        parts.scheme,
        (parts.hostname or "").lower(),
        parts.port or (443 if parts.scheme == "https" else None),
    )


def _password_key(realm_id: uuid.UUID) -> str:
    return (
        PASSWORD_LOGIN_SETTING
        if realm_id == INSTANCE_REALM_ID
        else f"{PASSWORD_LOGIN_SETTING}:{realm_id}"
    )


def _clean_domains(values: list[str]) -> list[str]:
    """`@Acme.com.` and `acme.com` are the same domain; lists are deduplicated and capped."""
    out: list[str] = []
    for value in values:
        d = value.strip().lower().removeprefix("@").rstrip(".")
        if d and len(d) <= 253 and d not in out:
            out.append(d)
    return out
