# SPDX-License-Identifier: Apache-2.0
"""Request and response shapes of the HTTP API: sign-in, accounts, sessions, projects (REPO-031: schemas.py re-exports them)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, model_validator


def _reject_nul(value: object) -> None:
    if isinstance(value, str) and "\x00" in value:
        raise ValueError("NUL characters are not allowed")
    if isinstance(value, (list, tuple)):
        for item in value:
            _reject_nul(item)
    if isinstance(value, dict):
        for key, item in value.items():
            _reject_nul(key)
            _reject_nul(item)


# A scope type is a short lower-case word chosen by the product (`instance`, `project`,
# `workspace`, ...): letters, digits and `_ . -`, starting with a letter (API-013)
SCOPE_TYPE = r"^[a-z][a-z0-9_.-]*$"
MAX_ITEM_CHARS = 2048  # one string inside a list; nothing legitimate is longer
MAX_DICT_CHARS = 32768  # a free-form object (a WebAuthn credential) in total


def _size(value: object, depth: int = 0) -> int:
    """Characters in all strings of a nested value (keys included); too deep counts as huge."""
    if depth > 12:
        return MAX_DICT_CHARS + 1
    if isinstance(value, str):
        return len(value)
    if isinstance(value, (list, tuple)):
        return sum(_size(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return sum(len(str(k)) + _size(v, depth + 1) for k, v in value.items())
    return 8


# API-008: the largest page any list endpoint returns; each endpoint keeps its own default
PAGE_MAX = 1000


class Body(BaseModel):
    """Base for request bodies. A NUL character is valid JSON but breaks databases (Postgres
    refuses it, SQLite's LIKE stops at it), so no field may contain one."""

    @model_validator(mode="after")
    def _no_nul(self) -> Body:
        for value in self.__dict__.values():
            _reject_nul(value)
        return self

    @model_validator(mode="after")
    def _bounded(self) -> Body:
        """Item and object sizes (the fields cap list lengths, this caps what is inside)."""
        for value in self.__dict__.values():
            if isinstance(value, list) and any(
                isinstance(item, str) and len(item) > MAX_ITEM_CHARS for item in value
            ):
                raise ValueError("a list item is too long")
            if isinstance(value, dict) and _size(value) > MAX_DICT_CHARS:
                raise ValueError("object too large")
        return self


class ConfigOut(BaseModel):
    signup_mode: str
    password_login: bool
    passkeys: bool = False  # sign in with a passkey is available here
    password_break_glass: bool = (
        False  # passwords are off, but this pool's administrators may still use one
    )
    mfa_required_for_admins: bool
    email: bool
    password_reset: bool
    password_min_length: int = 12  # for the "at least N characters" hint
    impersonation: bool = False
    oidc_provider: bool = False
    password_rules: PasswordRulesOut | None = None  # for the hint; the app's, with ?client_id=
    setup: bool = False  # no administrator yet: the sign-in page offers to create the first one
    setup_token_required: bool = False  # ...and asks for the setup token while this is true
    project: str | None = None  # the app named by ?client_id=, if any
    sso: list[str]
    sso_providers: list[dict[str, str]] = Field(default_factory=list)
    privacy_url: str | None = None  # a link for the sign-in and sign-up pages (PRIV-305)
    terms_url: str | None = None


class BootstrapIn(Body):
    email: str = Field(max_length=320)
    password: str = Field(max_length=2048)
    display_name: str = Field(default="", max_length=200)
    setup_token: str | None = Field(default=None, max_length=512)


class RegisterIn(Body):
    token: str | None = Field(default=None, max_length=512)  # none: open sign-up
    email: str = Field(max_length=320)
    password: str = Field(max_length=2048)
    display_name: str = Field(default="", max_length=200)
    client_id: str | None = Field(default=None, max_length=64)  # open sign-up to this app's pool


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str
    is_admin: bool
    mfa_enabled: bool
    must_change_password: bool
    email_verified: bool = False
    client_id: str | None = None  # after an invitation to an app: the app they sign in to


class LoginIn(Body):
    email: str = Field(max_length=320)
    password: str = Field(max_length=2048)
    client_id: str | None = Field(default=None, max_length=64)  # sign in among this app's people
    # an app with its own screens (no cookie): the id it was given at an earlier sign-in
    device_id: str | None = Field(default=None, max_length=64)


class LoginOut(BaseModel):
    status: str = "ok"
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    must_change_password: bool = False
    mfa_enrollment_required: bool = False
    refresh_token: str | None = None  # only when the deployment returns it in the body
    device_id: str | None = (
        None  # keep it and send it as `device_id` at the next sign-in (no cookie needed)
    )


class MfaRequiredOut(BaseModel):
    status: str = "mfa_required"
    mfa_ticket: str
    methods: list[str] = Field(default_factory=list)
    webauthn_options: dict[str, Any] | None = None


class MfaVerifyIn(Body):
    ticket: str = Field(max_length=4096)
    code: str | None = Field(default=None, max_length=64)
    webauthn: dict[str, Any] | None = None  # the browser's signed assertion, instead of a code
    device_id: str | None = Field(default=None, max_length=64)  # as at /login
    client_id: str | None = Field(default=None, max_length=64)  # as at /login


class RefreshIn(Body):
    refresh_token: str | None = Field(default=None, max_length=512)


class ChangePasswordIn(Body):
    current_password: str = Field(max_length=2048)
    new_password: str = Field(max_length=2048)
    mfa_code: str | None = Field(default=None, max_length=64)


class SessionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    user_agent: str
    ip: str
    current: bool


class PasswordRulesOut(BaseModel):
    min_length: int
    capital: bool
    number: bool
    symbol: bool
    common: bool
    max_age_days: int | None = None
    history: int = 0


class MeOut(BaseModel):
    kind: str
    user: UserOut
    restricted: bool
    roles: list[dict[str, str]]
    step_up_fresh: bool
    aal: int = 1  # assurance level of this session
    aal_possible: int = 1  # 2 once two-step verification is set up
    impersonator_id: uuid.UUID | None = None
    password_rules: PasswordRulesOut | None = None  # the rules for this person's own pool


class EnrollOut(BaseModel):
    secret: str
    uri: str


class CodeIn(Body):
    code: str = Field(max_length=64)


class RecoveryCodesOut(BaseModel):
    recovery_codes: list[str]


class DisableMfaIn(Body):
    password: str = Field(max_length=2048)
    code: str = Field(max_length=64)


class StepUpIn(Body):
    password: str = Field(max_length=2048)
    mfa_code: str | None = Field(default=None, max_length=64)
    webauthn_state: str | None = Field(default=None, max_length=4096)
    webauthn: dict[str, Any] | None = None


class StepUpOut(BaseModel):
    step_up_at: datetime
    valid_for: int


class InvitationIn(Body):
    role: str | None = Field(default=None, max_length=64)
    scope_type: str = Field(default="instance", max_length=64, pattern=SCOPE_TYPE)
    scope_id: str = Field(default="", max_length=128)
    make_admin: bool = False
    email: str | None = Field(default=None, max_length=320)
    ttl_days: int | None = Field(default=None, ge=1, le=365)
    max_uses: int = Field(default=1, ge=1, le=10000)
    project: str | None = Field(default=None, max_length=64)  # an app (client_id) it is for
    send_email: bool = False


class BulkInvitationIn(Body):
    """Invite many addresses at once: a list, a CSV (an `email` column, or one address per line), or both."""

    emails: list[str] = Field(default_factory=list, max_length=500)
    csv: str | None = Field(default=None, max_length=200_000)
    role: str | None = Field(default=None, max_length=64)  # QAuth's own people only
    scope_type: str = Field(default="instance", max_length=64, pattern=SCOPE_TYPE)
    scope_id: str = Field(default="", max_length=128)
    ttl_days: int | None = Field(default=None, ge=1, le=365)
    send_email: bool = False


class BulkInviteRow(BaseModel):
    email: str
    status: str  # invited, skipped or failed
    reason: str | None = None
    id: str | None = None
    token: str | None = None  # shown once, only when the link was not emailed


class BulkInvitationOut(BaseModel):
    invited: int
    skipped: int
    failed: int
    results: list[BulkInviteRow]


def bulk_addresses(body: BulkInvitationIn) -> list[str]:
    from ..identity.accounts import parse_invite_csv

    return [*body.emails, *(parse_invite_csv(body.csv) if body.csv else [])]


def bulk_out(results: list[Any]) -> BulkInvitationOut:
    rows = [
        BulkInviteRow(
            email=r.email,
            status=r.status,
            reason=r.reason,
            id=str(r.invitation_id) if r.invitation_id else None,
            token=r.token,
        )
        for r in results
    ]
    return BulkInvitationOut(
        invited=sum(r.status == "invited" for r in rows),
        skipped=sum(r.status == "skipped" for r in rows),
        failed=sum(r.status == "failed" for r in rows),
        results=rows,
    )


class ScimTokenIn(Body):
    name: str = Field(min_length=1, max_length=120)


class ScimTokenOut(BaseModel):
    id: str
    name: str
    created_at: datetime
    last_used_at: datetime | None = None
    token: str | None = None  # shown once, when the key is made
    base_url: str | None = None  # where the directory is pointed


class InvitationOut(BaseModel):
    id: uuid.UUID
    project: str | None = None
    role: str | None
    scope_type: str
    scope_id: str
    make_admin: bool
    administrator: bool = False  # an invitation to an app: the person becomes its administrator
    email: str | None
    expires_at: datetime
    max_uses: int
    uses: int
    revoked: bool
    token: str | None = None  # shown once, at creation; none when the link was emailed


class ApiTokenIn(Body):
    name: str = Field(min_length=1, max_length=120)
    scopes: list[str] = Field(min_length=1, max_length=100)
    bound_scope_type: str | None = Field(default=None, max_length=64, pattern=SCOPE_TYPE)
    bound_scope_id: str | None = Field(default=None, max_length=128)
    expires_in_days: int | None = Field(default=365, ge=1, le=3650)


class ApiTokenOut(BaseModel):
    id: uuid.UUID
    name: str
    prefix: str
    scopes: list[str]
    bound_scope_type: str
    bound_scope_id: str
    expires_at: datetime | None
    last_used_at: datetime | None
    token: str | None = None  # shown once, at creation


class AdminUserOut(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str
    status: str
    is_admin: bool
    mfa_enabled: bool
    must_change_password: bool
    email_verified: bool
    created_at: datetime
    last_login_at: datetime | None


class AdminUserPage(BaseModel):
    items: list[AdminUserOut]
    total: int


class ProfileIn(Body):
    display_name: str = Field(max_length=200)


class AdminUserCreateIn(Body):
    email: str = Field(max_length=320)
    password: str | None = Field(default=None, max_length=2048)
    display_name: str = Field(default="", max_length=200)
    is_admin: bool = False


class AdminUserPatchIn(Body):
    display_name: str | None = Field(default=None, max_length=200)
    is_admin: bool | None = None


class TempPasswordOut(BaseModel):
    temporary_password: str  # shown once


class AuditRowOut(BaseModel):
    id: int
    occurred_at: datetime
    event: str
    outcome: str
    product: str
    scope_type: str
    scope_id: str
    actor_type: str
    actor_id: str
    actor_email: str
    target_type: str
    target_id: str
    ip: str
    user_agent: str
    request_id: str
    details: dict[str, object]


class AuditPage(BaseModel):
    items: list[AuditRowOut]
    next_before_id: int | None


class HistoryRowOut(BaseModel):
    id: int
    occurred_at: datetime
    event: str
    outcome: str
    ip: str
    user_agent: str


class HistoryPage(BaseModel):
    items: list[HistoryRowOut]
    next_before_id: int | None


class RoleAssignmentIn(Body):
    user_id: uuid.UUID
    role: str = Field(max_length=64)
    scope_type: str = Field(default="instance", max_length=64, pattern=SCOPE_TYPE)
    scope_id: str = Field(default="", max_length=128)


class RoleAssignmentOut(BaseModel):
    user_id: uuid.UUID
    role: str
    scope_type: str
    scope_id: str


class TokenIn(Body):
    token: str = Field(max_length=512)


class ForgotIn(Body):
    email: str = Field(max_length=320)
    client_id: str | None = Field(default=None, max_length=64)  # an app's people, not QAuth's


class ResetIn(Body):
    token: str = Field(max_length=512)
    new_password: str = Field(max_length=2048)


class EmailChangeIn(Body):
    new_email: str = Field(max_length=320)
    password: str = Field(max_length=2048)
    mfa_code: str | None = Field(default=None, max_length=64)


class SmtpSettingsIn(Body):
    host: str = Field(max_length=255)
    port: int = Field(ge=1, le=65535)
    sender: str = Field(max_length=320)
    username: str = Field(default="", max_length=255)
    password: str | None = Field(default=None, max_length=1024)  # omit to keep the saved one
    security: str = Field(default="starttls", pattern="^(starttls|ssl|none)$")


class SmtpTestIn(Body):
    to: str = Field(max_length=320)


class LinkOut(BaseModel):
    link: str  # shown once


class SmtpSettingsOut(BaseModel):
    host: str | None = None
    port: int | None = None
    sender: str | None = None
    username: str | None = None
    security: str | None = None
    enabled: bool = False
    tested_at: datetime | None = None
    password_set: bool = False


class StatusOut(BaseModel):
    status: str = "ok"


class JwkOut(BaseModel):
    kty: str
    crv: str
    alg: str
    use: str
    kid: str
    x: str


class JwksOut(BaseModel):
    """A pool's public keys (API-019)."""

    keys: list[JwkOut]


class IntrospectRoleOut(BaseModel):
    role: str
    scope_type: str
    scope_id: str | None = None


class IntrospectBoundScopeOut(BaseModel):
    type: str
    id: str


class IntrospectOut(BaseModel):
    """The answer of /introspect: `{"active": false}` and nothing else for a token that is not valid
    (sent with response_model_exclude_unset, so a field the answer did not set is not shown)."""

    active: bool
    sub: str | None = None
    token_type: str | None = None
    email: str | None = None
    is_admin: bool | None = None
    restricted: bool | None = None
    roles: list[IntrospectRoleOut] | None = None
    sid: str | None = None
    imp: str | None = None
    token_id: str | None = None
    scopes: list[str] | None = None
    bound_scope: IntrospectBoundScopeOut | None = None


class DiscoveryOut(BaseModel):
    """OpenID Connect discovery document (API-019)."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str
    revocation_endpoint: str
    end_session_endpoint: str
    jwks_uri: str
    response_types_supported: list[str]
    grant_types_supported: list[str]
    subject_types_supported: list[str]
    id_token_signing_alg_values_supported: list[str]
    scopes_supported: list[str]
    response_modes_supported: list[str]
    code_challenge_methods_supported: list[str]
    acr_values_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]
    claims_supported: list[str]
    backchannel_logout_supported: bool
    backchannel_logout_session_supported: bool
    revocation_endpoint_auth_methods_supported: list[str]
