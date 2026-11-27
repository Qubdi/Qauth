# SPDX-License-Identifier: Apache-2.0
"""Login, sessions, refresh-token rotation and immediate revocation."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from ..audit import Actor
from ..audit import realm_of as _realm_of
from ..models import User

REFRESH_PREFIX = "qr_"


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in: int  # seconds the access token lives
    session_id: uuid.UUID


@dataclass(frozen=True)
class LoginResult:
    status: str  # "ok" | "mfa_required"
    tokens: TokenPair | None = None
    mfa_ticket: str | None = None
    must_change_password: bool = False
    mfa_enrollment_required: bool = False  # signed in, but must set up MFA before anything else
    mfa_methods: tuple[str, ...] = ()  # what the person can use: totp, webauthn, recovery, email
    webauthn_options: dict[str, Any] | None = None  # for navigator.credentials.get()
    device_id: str | None = None  # the device id to hand back to the browser after a sign-in


def _user_actor(user: User) -> Actor:
    return Actor("user", str(user.id), user.email, realm_id=_realm_of(user))
