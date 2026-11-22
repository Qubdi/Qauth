# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Principal:
    """Who is acting: a signed-in user, or an API token acting for its owner."""

    kind: str  # "user" | "token"
    user_id: uuid.UUID
    email: str
    is_admin: bool = False
    display_name: str = ""
    session_id: uuid.UUID | None = None
    token_id: uuid.UUID | None = None
    scopes: frozenset[str] | None = None  # API tokens: the permissions the token may use
    bound_scope: tuple[str, str] | None = None  # API tokens: limited to one scope
    step_up_at: datetime | None = None  # when this session last re-entered its credentials
    mfa_enabled: bool = False
    must_change_password: bool = False
    impersonator_id: uuid.UUID | None = None  # an admin acting as this user (support)
    aal: int = 1  # assurance level of this session (1 one factor, 2 two factors)
    restricted: bool = False  # signed in, but must enroll MFA before anything else
