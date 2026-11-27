# SPDX-License-Identifier: Apache-2.0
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
    password_break_glass: bool = False  # passwords are off, but this pool's administrators may still use one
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
    device_id: str | None = None  # keep it and send it as `device_id` at the next sign-in (no cookie needed)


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
    tested_at: str | None = None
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


class RoleIn(Body):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    description: str = Field(default="", max_length=300)
    permissions: list[str] = Field(default_factory=list, max_length=500)


class RolePatchIn(Body):
    description: str | None = Field(default=None, max_length=300)
    permissions: list[str] | None = Field(default=None, max_length=500)


class RoleOut(BaseModel):
    name: str
    builtin: bool
    description: str
    permissions: list[str]


class WebhookIn(Body):
    url: str = Field(max_length=1000)
    secret: str | None = Field(default=None, max_length=512)  # omit to keep the saved one
    enabled: bool = True
    replay_history: bool = False  # a new webhook gets the retained log from the start, on request


class SigningKeyOut(BaseModel):
    kid: str
    active: bool
    created_at: datetime


class KeysOut(BaseModel):
    rotate_every_days: int | None = None
    next_rotation: datetime | None = None
    grace_seconds: int
    keys: list[SigningKeyOut]


class KeyScheduleIn(Body):
    rotate_every_days: int | None = Field(default=None, ge=7, le=730)  # none: by hand only


class WebhookOut(BaseModel):
    url: str | None = None
    enabled: bool = False
    secret_set: bool = False


class DeleteAccountIn(Body):
    password: str = Field(default="", max_length=2048)  # empty for a single sign-on only account
    mfa_code: str | None = Field(default=None, max_length=64)


class ImpersonateIn(Body):
    reason: str = Field(max_length=300)


class ImpersonationOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    session_id: uuid.UUID


class SsoProviderIn(Body):
    slug: str = Field(min_length=2, max_length=48, pattern=r"^[a-z][a-z0-9-]*$")
    label: str = Field(max_length=100)
    issuer: str = Field(max_length=500)
    client_id: str = Field(max_length=255)
    client_secret: str = Field(max_length=512)
    scopes: str = Field(default="openid email profile", max_length=300)
    allowed_domains: list[str] = Field(default_factory=list, max_length=100)
    enabled: bool = True
    auto_create: bool = False  # create accounts on first sign-in for the allowed domains


class SsoProviderPatchIn(Body):
    label: str | None = Field(default=None, max_length=100)
    client_secret: str | None = Field(default=None, max_length=512)
    scopes: str | None = Field(default=None, max_length=300)
    allowed_domains: list[str] | None = Field(default=None, max_length=100)
    enabled: bool | None = None
    auto_create: bool | None = None


class SsoProviderOut(BaseModel):
    slug: str
    label: str
    issuer: str
    client_id: str
    scopes: str
    allowed_domains: list[str]
    enabled: bool
    auto_create: bool = False
    secret_set: bool = True


class RiskIn(Body):
    mode: str = Field(pattern="^(off|notify|challenge)$")


class RiskOut(BaseModel):
    mode: str  # off | notify | challenge
    country_known: bool  # the server can see a country (QAUTH_COUNTRY_HEADER is set)


class RetentionIn(Body):
    days: int | None = Field(default=None, ge=30, le=3650)  # none: follow the default again


class RetentionOut(BaseModel):
    days: int  # how long this pool's log is kept now
    custom: bool  # chosen by the pool, rather than the default
    default_days: int


class PasswordLoginIn(Body):
    enabled: bool


class PoolPasswordLoginOut(BaseModel):
    enabled: bool
    providers: int  # enabled single sign-on providers of the pool


class ProjectOut(BaseModel):
    client_id: str
    name: str
    member: bool
    two_step_required: bool
    two_step: bool
    can_manage: bool
    administrator: bool = False  # an administrator of this app
    in_group: bool = False  # the app shares its people with the other apps of a group
    same_pool: bool = True  # false for QAuth's administrator: they set the app up but are not its people


class WebAuthnStateOut(BaseModel):
    options: dict[str, Any]
    state: str


class WebAuthnRegisterIn(Body):
    state: str = Field(max_length=4096)
    credential: dict[str, Any]
    name: str = Field(default="Security key", max_length=120)
    passkey: bool = False  # it was made as a passkey (the options asked for one)


class PasskeyOptionsIn(Body):
    client_id: str | None = Field(default=None, max_length=64)  # the app the person is signing in to


class PasskeyLoginIn(Body):
    state: str = Field(max_length=4096)
    credential: dict[str, Any]
    client_id: str | None = Field(default=None, max_length=64)


class WebAuthnRegisterOut(BaseModel):
    id: uuid.UUID
    recovery_codes: list[str] | None = None  # only when this key is the first second factor


class WebAuthnKeyOut(BaseModel):
    id: uuid.UUID
    name: str
    passkey: bool = False  # can sign in on its own, without a password
    created_at: datetime
    last_used_at: datetime | None


class IntrospectIn(Body):
    token: str = Field(max_length=4096)


class OidcClientIn(Body):
    name: str = Field(max_length=120)
    realm_id: uuid.UUID | None = None  # a group to put the app in; none: it gets its own people
    redirect_uris: list[str] = Field(min_length=1, max_length=10)
    scopes: list[str] = Field(default_factory=lambda: ["openid", "profile", "email"], max_length=8)
    public: bool = False
    backchannel_logout_uri: str | None = Field(default=None, max_length=500)
    post_logout_redirect_uris: list[str] = Field(default_factory=list, max_length=10)
    lifecycle_uri: str | None = Field(default=None, max_length=500)


class OidcClientPatchIn(Body):
    redirect_uris: list[str] | None = Field(default=None, max_length=10)
    post_logout_redirect_uris: list[str] | None = Field(default=None, max_length=10)
    scopes: list[str] | None = Field(default=None, max_length=8)
    lifecycle_uri: str | None = Field(default=None, max_length=500)  # "": stop sending events
    enabled: bool | None = None
    rotate_secret: bool = False


class OidcClientOut(BaseModel):
    client_id: str
    name: str
    redirect_uris: list[str]
    scopes: list[str]
    public: bool
    enabled: bool
    backchannel_logout_uri: str | None
    post_logout_redirect_uris: list[str] = Field(default_factory=list)
    lifecycle_uri: str | None = None
    realm_id: uuid.UUID
    client_secret: str | None = None  # shown once, when created or rotated


class InstancePasswordRulesOut(BaseModel):
    rules: PasswordRulesOut  # what applies to QAuth's own people now
    defaults: PasswordRulesOut  # the server settings (`.env`)
    customised: bool  # true when saved here, so the server settings are not in use


class RealmAppOut(BaseModel):
    client_id: str
    name: str


class RealmOut(BaseModel):
    """A pool of people: how many, never who."""

    id: uuid.UUID
    slug: str
    name: str
    kind: str  # group | standalone
    users: int
    apps: list[RealmAppOut]
    # a group's key settings (sso, sso_only, sign_up, two_step), for its badges; none for an app's own people
    settings: dict[str, Any] | None = None


class RealmIn(Body):
    name: str = Field(min_length=1, max_length=120)


class RealmMoveIn(Body):
    realm_id: uuid.UUID | None = None  # a group; none: the app gets a pool of its own


class SsoChoiceIn(Body):
    mode: str = Field(pattern="^(inherit|selected|none)$")
    providers: list[str] = Field(default_factory=list, max_length=50)


class PasswordChoiceIn(Body):
    """A pool's whole set of password rules. Each may be looser or stricter than the instance's."""

    min_length: int = Field(ge=8, le=200)
    capital: bool
    number: bool
    symbol: bool
    common: bool
    max_age_days: int | None = Field(default=None, ge=1, le=3650)
    history: int = Field(default=0, ge=0, le=24)


class ProjectInvitationIn(Body):
    email: str | None = Field(default=None, max_length=320)
    administrator: bool = False  # the person becomes an administrator of the app
    ttl_days: int = Field(default=7, ge=1, le=365)
    max_uses: int = Field(default=1, ge=1, le=1000)
    send_email: bool = False


class FirstAdminIn(Body):
    """Break-glass: invite the first administrator of an app's pool."""

    email: str = Field(max_length=320)
    ttl_days: int = Field(default=7, ge=1, le=30)
    send_email: bool = False


class PoolPasswordResetIn(Body):
    email: str = Field(max_length=320)


class MemberIn(Body):
    email: str = Field(max_length=320)
    administrator: bool | None = None  # also set or clear their flag as an administrator of the app


class AdministratorIn(Body):
    administrator: bool


class MailLinksIO(Body):
    """Where the links in an app's mail lead: a template holding `{token}`, or nothing for QAuth's page."""

    verify: str | None = Field(default=None, max_length=500)
    reset: str | None = Field(default=None, max_length=500)
    invite: str | None = Field(default=None, max_length=500)
    email_change: str | None = Field(default=None, max_length=500)


class OriginsIO(Body):
    origins: list[str] = Field(default_factory=list, max_length=20)


class ProjectPolicyIn(Body):
    access: str | None = Field(default=None, pattern="^(members|everyone)$")
    mfa: str | None = Field(default=None, pattern="^(inherit|required|off)$")
    sso: SsoChoiceIn | None = None
    email: str | None = Field(default=None, pattern="^(inherit|own|off)$")
    password: PasswordChoiceIn | None = None
    # an app in a group, for this app only and on top of its group (never lower than the group)
    extra_mfa: bool | None = None
    extra_members_only: bool | None = None


class SignupIO(Body):
    mode: str = Field(pattern="^(invite_only|open|closed)$")
    domains: list[str] = Field(default_factory=list, max_length=100)
    require_verified: bool = False


class AppDefaultsIO(Body):
    mfa: str = Field(pattern="^(required|off)$")


# ---- administration answers (typed, so nothing but these fields can leave) ----


class ExportProfile(BaseModel):
    id: str
    email: str
    display_name: str
    status: str
    is_admin: bool
    email_verified: bool
    mfa_enabled: bool
    created_at: str
    last_login_at: str | None
    password_changed_at: str | None


class ExportRole(BaseModel):
    role: str
    scope_type: str
    scope_id: str


class ExportSession(BaseModel):
    id: str
    created_at: str
    last_seen_at: str
    ip: str | None
    user_agent: str | None
    revoked_at: str | None


class ExportApiToken(BaseModel):
    id: str
    name: str
    scopes: list[str]
    created_at: str
    revoked: bool


class ExportKey(BaseModel):
    name: str
    created_at: str


class ExportProvider(BaseModel):
    provider_id: str
    email: str | None


class ExportMembership(BaseModel):
    client_id: str
    since: str
    administrator: bool = False


class ExportAuthenticator(BaseModel):
    client_id: str
    enabled: bool


class ExportRedeemed(BaseModel):
    invitation_id: str
    at: str


class ExportInvitation(BaseModel):
    id: str
    role: str | None
    created_at: str


class ExportAuditEvent(BaseModel):
    id: int
    occurred_at: str
    event: str
    outcome: str
    as_: str = Field(alias="as")
    ip: str | None
    user_agent: str | None

    model_config = {"populate_by_name": True}


class UserExportOut(BaseModel):
    """Everything held about one person (never a secret)."""

    exported_at: str
    profile: ExportProfile
    roles: list[ExportRole]
    sessions: list[ExportSession]
    api_tokens: list[ExportApiToken]
    security_keys: list[ExportKey]
    sign_in_providers: list[ExportProvider]
    project_memberships: list[ExportMembership]
    project_authenticators: list[ExportAuthenticator]
    invitations_redeemed: list[ExportRedeemed]
    invitations_created: list[ExportInvitation]
    # more of what is held about the person (PRIV-018); the lists are free-form, so they can grow
    queued_mail: list[dict[str, Any]] = Field(default_factory=list)
    email_change_requests: list[dict[str, Any]] = Field(default_factory=list)
    app_events: list[dict[str, Any]] = Field(default_factory=list)
    app_grants: list[dict[str, Any]] = Field(default_factory=list)
    invitations_addressed: list[dict[str, Any]] = Field(default_factory=list)
    audit_events: list[ExportAuditEvent]


class SignupSettingsOut(BaseModel):
    mode: str
    domains: list[str]
    require_verified: bool


class PoolSignupIn(Body):
    mode: str = Field(pattern="^(invite_only|open)$")
    domains: list[str] = Field(default_factory=list, max_length=100)


class PoolSignupOut(BaseModel):
    mode: str
    domains: list[str]
    email_ready: bool  # sign-up can only be opened when email works for this app


class DomainOut(BaseModel):
    """A company email domain the pool lists, and whether its ownership is proved."""

    domain: str
    verified: bool
    verified_at: str | None
    checked_at: str | None
    used_for: list[str]  # "sign-up" and/or "provider:<slug>"
    record_name: str  # publish a TXT record here ...
    record_value: str  # ... with this value


class SsoTestOut(BaseModel):
    issuer: str
    keys: int
    redirect_uri: str | None


class ProjectInvitationOut(BaseModel):
    id: str
    token: str | None  # shown once; none when the link was emailed (only the mailbox gets it)
    email: str | None
    administrator: bool = False


class MemberOut(BaseModel):
    user_id: str
    email: str
    display_name: str
    status: str
    administrator: bool
    two_step: bool
    since: str
    member: bool


class UserProjectOut(BaseModel):
    client_id: str
    name: str
    member: bool
    two_step_required: bool
    two_step: bool


class ProjectProviderOut(BaseModel):
    slug: str
    label: str


class ProjectSsoOut(BaseModel):
    mode: str
    providers: list[str]


class ProjectViewOut(BaseModel):
    client_id: str
    name: str
    redirect_uris: list[str]
    post_logout_redirect_uris: list[str] = Field(default_factory=list)
    mail_links: dict[str, str] = Field(default_factory=dict)
    allowed_origins: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    public: bool
    enabled: bool
    access: str
    members: int
    mfa: str
    mfa_required: bool
    mfa_default: str
    extra: dict[str, bool] = Field(default_factory=dict)  # this app only: mfa, members_only
    group_asks_mfa: bool = False  # the group (or the app's own choice) already requires it
    group_asks_members_only: bool = False
    providers: list[ProjectProviderOut]
    sso: ProjectSsoOut
    sso_effective: list[str]
    email: str
    realm: RealmOut  # the pool of people this app belongs to
    password: PasswordRulesOut  # the rules of this app's pool (a group's apps share them)
    password_instance: PasswordRulesOut  # QAuth's own, which new pools start from
    email_settings: SmtpSettingsOut
    lifecycle_uri: str | None = None  # where the app is told about changes to its people
    events: dict[str, int] = Field(default_factory=dict)  # those events by state: pending, done, failed
    policy_scope: str = "app"


class ProjectMfaStatusOut(BaseModel):
    client_id: str
    name: str
    required: bool
    enabled: bool
    verified_in_this_session: bool
    recovery_left: int
