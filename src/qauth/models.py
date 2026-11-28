# SPDX-License-Identifier: Apache-2.0
"""Database tables. All are prefixed `qauth_` and live on their own metadata, so a product
can create them with its own migrations."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    false,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .ids import new_id
from .types import UTCDateTime


class Base(DeclarativeBase):
    pass


def _id() -> uuid.UUID:
    """UUIDv7: time-ordered, so inserts stay index-local (random v4 keys fragment indexes)."""
    return new_id()


# QAuth's own people (its administrators) live in this pool. It has no row in `qauth_realms`.
INSTANCE_REALM_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")
_INSTANCE_DEFAULT = text(f"'{INSTANCE_REALM_ID}'")  # DB-329: what the migrations set on realm_id


class Realm(Base):
    """One pool of people. A `group` is shared by several apps; a `standalone` pool belongs to
    exactly one app. People in one pool cannot be read or used from another."""

    __tablename__ = "qauth_realms"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(16))  # group | standalone
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # The password rules of this pool's people: a full set (see realms.py), copied from the
    # instance's when the pool is made. A key that is missing falls back to the instance value.
    password_rules: Mapped[dict[str, Any]] = mapped_column(
        JSON, default=dict, server_default=text("'{}'")
    )


class User(Base):
    __tablename__ = "qauth_users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    realm_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, default=INSTANCE_REALM_ID, server_default=_INSTANCE_DEFAULT
    )
    email: Mapped[str] = mapped_column(String(320))  # stored lower-case; unique per realm
    display_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str | None] = mapped_column(String(255), default=None)
    status: Mapped[str] = mapped_column(String(16), default="active")  # active | disabled
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    session_version: Mapped[int] = mapped_column(Integer, default=0)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_secret_enc: Mapped[str | None] = mapped_column(String(512), default=None)
    mfa_pending_enc: Mapped[str | None] = mapped_column(String(512), default=None)
    mfa_last_step: Mapped[int] = mapped_column(BigInteger, default=0)
    mfa_grace_until: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    password_changed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    self_registered: Mapped[bool] = mapped_column(Boolean, default=False)  # joined by open sign-up
    # disabled by the person's directory (SCIM active=false) rather than an administrator: only then
    # may the directory switch the account on again (SEC-173)
    disabled_by_directory: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false()
    )

    __table_args__ = (UniqueConstraint("realm_id", "email", name="uq_qauth_users_realm_email"),)


class AuthSession(Base):
    __tablename__ = "qauth_sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    sv: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    revoke_reason: Mapped[str | None] = mapped_column(String(64), default=None)
    step_up_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    user_agent: Mapped[str] = mapped_column(String(400), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)  # hard limit
    impersonator_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, default=None)
    idp_sid: Mapped[str | None] = mapped_column(String(255), default=None)  # SSO session id
    auth_method: Mapped[str] = mapped_column(
        String(64), default="password"
    )  # password, sso:<slug>, ...
    aal: Mapped[int] = mapped_column(Integer, default=1)  # assurance level, see assurance.py
    proofs: Mapped[list[str]] = mapped_column(
        JSON, default=list
    )  # projects whose 2FA this session passed

    __table_args__ = (
        Index("ix_qauth_sessions_user", "user_id"),
        # the live-session lookups (per person, and the health count) never read revoked rows
        Index(
            "ix_qauth_sessions_active",
            "user_id",
            postgresql_where=text("revoked_at IS NULL"),
            sqlite_where=text("revoked_at IS NULL"),
        ),
        # the housekeeping purge reads only dead rows (DB-029)
        Index(
            "ix_qauth_sessions_revoked",
            "revoked_at",
            postgresql_where=text("revoked_at IS NOT NULL"),
            sqlite_where=text("revoked_at IS NOT NULL"),
        ),
        Index("ix_qauth_sessions_last_seen", "last_seen_at"),  # the idle purge (DB-029)
        Index(
            "ix_qauth_sessions_expires",
            "expires_at",
            postgresql_where=text("expires_at IS NOT NULL"),
            sqlite_where=text("expires_at IS NOT NULL"),
        ),
    )


class RefreshToken(Base):
    __tablename__ = "qauth_refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    session_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_sessions.id", ondelete="CASCADE")
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    replays: Mapped[int] = mapped_column(Integer, default=0)

    __table_args__ = (
        Index("ix_qauth_refresh_session_used", "session_id", "used_at"),
        Index("ix_qauth_refresh_expires", "expires_at"),
    )


class Invitation(Base):
    __tablename__ = "qauth_invitations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    email: Mapped[str | None] = mapped_column(String(320), default=None)  # optional binding
    role: Mapped[str | None] = mapped_column(String(64), default=None)
    scope_type: Mapped[str] = mapped_column(String(64), default="instance")
    scope_id: Mapped[str] = mapped_column(String(128), default="")
    make_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    # an invitation to an app: the person becomes an administrator of it
    project_admin: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    project: Mapped[str | None] = mapped_column(String(64), default=None)  # client_id it is for
    emailed: Mapped[bool] = mapped_column(Boolean, default=False)  # sent by the system to `email`
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    max_uses: Mapped[int] = mapped_column(Integer, default=1)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, default=None)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # the pool it is for; None on rows made before the column existed (SEC-150)
    realm_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, default=None)

    __table_args__ = (
        # address lookups (bulk invite, erasure) and per-app lists (DB-033), and the expiry purge
        Index(
            "ix_qauth_invitations_email",
            "email",
            postgresql_where=text("email IS NOT NULL"),
            sqlite_where=text("email IS NOT NULL"),
        ),
        Index(
            "ix_qauth_invitations_project",
            "project",
            postgresql_where=text("project IS NOT NULL"),
            sqlite_where=text("project IS NOT NULL"),
        ),
        Index("ix_qauth_invitations_expires", "expires_at"),
        Index(
            "ix_qauth_invitations_revoked",
            "revoked_at",
            postgresql_where=text("revoked_at IS NOT NULL"),
            sqlite_where=text("revoked_at IS NOT NULL"),
        ),
    )


class InvitationRedemption(Base):
    __tablename__ = "qauth_invitation_redemptions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    invitation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_invitations.id", ondelete="CASCADE")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    redeemed_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (
        Index("ix_qauth_redemptions_invitation", "invitation_id"),
        Index("ix_qauth_redemptions_user", "user_id"),
    )


class RecoveryCode(Base):
    __tablename__ = "qauth_recovery_codes"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    code_hash: Mapped[str] = mapped_column(String(64))
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    __table_args__ = (Index("ix_qauth_recovery_user", "user_id"),)


class ThrottleCounter(Base):
    __tablename__ = "qauth_throttle_counters"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
    window_start: Mapped[datetime] = mapped_column(UTCDateTime)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    __table_args__ = (Index("ix_qauth_throttle_window", "window_start"),)  # the idle purge (DB-029)


class EphemeralKey(Base):
    """One-time marks and housekeeping claims (see `EphemeralStore`)."""

    __tablename__ = "qauth_ephemeral_keys"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class KnownAddress(Base):
    __tablename__ = "qauth_known_addresses"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_users.id", ondelete="CASCADE"), primary_key=True
    )
    ip_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_success: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (Index("ix_qauth_known_addresses_seen", "last_success"),)  # the purge (DB-029)


class KnownSignal(Base):
    """A device (a browser's cookie) or country a person has signed in from, kept as a keyed hash.
    A sign-in from one that is not here, when the person has others, is unusual (see risk.py)."""

    __tablename__ = "qauth_known_signals"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_users.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[str] = mapped_column(String(16), primary_key=True)  # device | country
    value_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_success: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (Index("ix_qauth_known_signals_seen", "last_success"),)  # the purge (DB-029)


class ApiToken(Base):
    __tablename__ = "qauth_api_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(120))
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    token_hash: Mapped[str] = mapped_column(String(64))
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    bound_scope_type: Mapped[str] = mapped_column(String(64), default="")
    bound_scope_id: Mapped[str] = mapped_column(String(128), default="")
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (
        Index("ix_qauth_api_tokens_user", "user_id"),
        Index(
            "ix_qauth_api_tokens_expires",
            "expires_at",
            postgresql_where=text("expires_at IS NOT NULL"),
            sqlite_where=text("expires_at IS NOT NULL"),
        ),
        Index(
            "ix_qauth_api_tokens_revoked",
            "revoked_at",
            postgresql_where=text("revoked_at IS NOT NULL"),
            sqlite_where=text("revoked_at IS NOT NULL"),
        ),
    )


class ScimToken(Base):
    """A directory's key to one pool of people (SCIM provisioning). Only a hash is stored."""

    __tablename__ = "qauth_scim_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    realm_id: Mapped[uuid.UUID] = mapped_column(Uuid)  # QAuth's own pool has no row of its own
    name: Mapped[str] = mapped_column(String(120))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, default=None)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (Index("ix_qauth_scim_tokens_realm", "realm_id"),)


class RoleAssignment(Base):
    __tablename__ = "qauth_role_assignments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    role: Mapped[str] = mapped_column(String(64))
    scope_type: Mapped[str] = mapped_column(String(64), default="instance")
    scope_id: Mapped[str] = mapped_column(String(128), default="")

    __table_args__ = (
        UniqueConstraint("user_id", "role", "scope_type", "scope_id", name="uq_qauth_assignment"),
    )


class AuditLog(Base):
    __tablename__ = "qauth_audit_log"

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    event: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16))  # success | failure
    product: Mapped[str] = mapped_column(String(32), default="")
    scope_type: Mapped[str] = mapped_column(String(64), default="")
    scope_id: Mapped[str] = mapped_column(String(128), default="")
    actor_type: Mapped[str] = mapped_column(String(16), default="")  # user | token | system
    actor_id: Mapped[str] = mapped_column(String(64), default="")
    actor_email: Mapped[str] = mapped_column(String(320), default="")
    target_type: Mapped[str] = mapped_column(String(32), default="")
    target_id: Mapped[str] = mapped_column(String(64), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(400), default="")
    request_id: Mapped[str] = mapped_column(String(64), default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # the pool the event is about: QAuth's administrators read only rows of QAuth's own pool
    realm_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, default=INSTANCE_REALM_ID, server_default=_INSTANCE_DEFAULT
    )
    # keyed hash of the identifier of a failed sign-in (a copy of details["identifier_hash"]), in
    # a column so an erasure finds the rows by index instead of scanning the table (DB-030)
    identifier_hash: Mapped[str | None] = mapped_column(String(128), default=None)

    __table_args__ = (
        Index("ix_qauth_audit_realm", "realm_id", "id"),
        Index(
            "ix_qauth_audit_identifier",
            "identifier_hash",
            postgresql_where=text("identifier_hash IS NOT NULL"),
            sqlite_where=text("identifier_hash IS NOT NULL"),
        ),
        Index("ix_qauth_audit_event_time", "event", "occurred_at"),
        Index("ix_qauth_audit_actor", "actor_id", "id"),
        Index("ix_qauth_audit_target", "target_id", "id"),
    )


class SigningKey(Base):
    __tablename__ = "qauth_signing_keys"

    kid: Mapped[str] = mapped_column(String(32), primary_key=True)
    realm_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, default=INSTANCE_REALM_ID, server_default=_INSTANCE_DEFAULT
    )  # whose tokens it signs
    private_enc: Mapped[str] = mapped_column(String(1024))
    active: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    retired_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    __table_args__ = (
        # at most one signing key is active per pool at a time
        Index(
            "uq_qauth_signing_keys_active",
            "realm_id",
            unique=True,
            postgresql_where=text("active"),
            sqlite_where=text("active"),
        ),
    )


class InstanceSetting(Base):
    __tablename__ = "qauth_instance_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON)


class EmailToken(Base):
    """Single-use tokens sent by email: verification, password reset, email change."""

    __tablename__ = "qauth_email_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    purpose: Mapped[str] = mapped_column(String(32))  # verify_email | reset_password | change_email
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    new_email: Mapped[str | None] = mapped_column(String(320), default=None)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (
        Index("ix_qauth_email_tokens_user", "user_id", "purpose"),
        Index("ix_qauth_email_tokens_expires", "expires_at"),
        Index(
            "ix_qauth_email_tokens_used",
            "used_at",
            postgresql_where=text("used_at IS NOT NULL"),
            sqlite_where=text("used_at IS NOT NULL"),
        ),
    )


class OutboxMessage(Base):
    """Email waiting to be sent. Written in the same transaction as the action that caused it."""

    __tablename__ = "qauth_outbox"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    to_address: Mapped[str] = mapped_column(String(320))
    subject: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(String(20000))
    status: Mapped[str] = mapped_column(
        String(16), default="pending"
    )  # pending|sending|sent|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_error: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    project: Mapped[str | None] = mapped_column(String(64), default=None)  # client_id, or None
    # the pool of the person it is for; None on rows made before the column existed (SEC-150)
    realm_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, default=None)
    # 1: a person is waiting for it (a reset link), sent before the rest (SRV-301)
    priority: Mapped[int] = mapped_column(Integer, default=0, server_default="0")

    __table_args__ = (
        Index("ix_qauth_outbox_due", "status", "next_attempt_at"),
        Index(
            "ix_qauth_outbox_to_address", "to_address"
        ),  # erasure looks mail up by address (DB-325)
    )


class AppEvent(Base):
    """A change to a person, waiting to be sent to one app. Written in the same transaction as the
    change, so it is neither lost nor sent for something that was rolled back."""

    __tablename__ = "qauth_app_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    client_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("qauth_oidc_clients.client_id", ondelete="CASCADE")
    )
    realm_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    event: Mapped[str] = mapped_column(String(32))  # user.created | user.disabled | ...
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid)  # no foreign key: the person may be gone
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(
        String(16), default="pending"
    )  # pending|sending|done|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_error: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    __table_args__ = (
        Index("ix_qauth_app_events_due", "status", "next_attempt_at"),
        Index("ix_qauth_app_events_client", "client_id", "created_at"),
        Index(
            "ix_qauth_app_events_user", "user_id"
        ),  # erasure and export look events up by person (DB-325)
        # the dispatcher's claim reads pending rows oldest first (DB-326)
        Index(
            "ix_qauth_app_events_claim",
            "created_at",
            postgresql_where=text("status = 'pending'"),
            sqlite_where=text("status = 'pending'"),
        ),
        # the ordering and lag queries read only undelivered rows (DB-067)
        Index(
            "ix_qauth_app_events_open",
            "client_id",
            "created_at",
            postgresql_where=text("status IN ('pending', 'sending')"),
            sqlite_where=text("status IN ('pending', 'sending')"),
        ),
    )


class PasswordHistory(Base):
    __tablename__ = "qauth_password_history"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (Index("ix_qauth_pwhistory_user", "user_id", "created_at"),)


class CustomRole(Base):
    __tablename__ = "qauth_custom_roles"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str] = mapped_column(String(300), default="")
    permissions: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class SinkState(Base):
    """How far each audit sink has delivered (at-least-once, in order)."""

    __tablename__ = "qauth_sink_state"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_id: Mapped[int] = mapped_column(BigInteger, default=0)
    last_error: Mapped[str] = mapped_column(String(500), default="")
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class SinkErasureNotice(Base):
    """PRIV-303: a `privacy.erasure` notice a sink did not take, kept until it is delivered or too
    old. The row holds the notice body (the erased person's raw id and the pseudonym) and is deleted
    on delivery or when it is given up."""

    __tablename__ = "qauth_sink_erasure_notices"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    sink_name: Mapped[str] = mapped_column(String(64))
    body: Mapped[str] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (Index("ix_qauth_sink_erasure_next", "next_attempt_at"),)


class WebAuthnCredential(Base):
    __tablename__ = "qauth_webauthn_credentials"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    credential_id: Mapped[str] = mapped_column(String(512), unique=True)  # base64url
    public_key: Mapped[str] = mapped_column(String(2048))  # base64url COSE key
    sign_count: Mapped[int] = mapped_column(BigInteger, default=0)
    name: Mapped[str] = mapped_column(String(120), default="")
    transports: Mapped[list[str]] = mapped_column(JSON, default=list)
    # made as a passkey: findable by the device without typing an email, and the person's presence
    # and identity were verified when it was added. Only these can sign someone in by themselves;
    # a plain security key stays a second factor.
    passkey: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    __table_args__ = (Index("ix_qauth_webauthn_user", "user_id"),)


class SsoProvider(Base):
    __tablename__ = "qauth_sso_providers"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    realm_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, default=INSTANCE_REALM_ID, server_default=_INSTANCE_DEFAULT
    )  # whose people sign in through it
    slug: Mapped[str] = mapped_column(String(48), unique=True)
    label: Mapped[str] = mapped_column(String(100))
    issuer: Mapped[str] = mapped_column(String(500))
    client_id: Mapped[str] = mapped_column(String(255))
    client_secret_enc: Mapped[str] = mapped_column(String(1024))
    scopes: Mapped[str] = mapped_column(String(300), default="openid email profile")
    allowed_domains: Mapped[list[str]] = mapped_column(JSON, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # people from the allowed (and, for an app or group, verified) domains get an account the first
    # time they sign in through it; without this only people who already have one, or an invitation
    auto_create: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (Index("ix_qauth_sso_providers_realm", "realm_id"),)


class AuthIdentity(Base):
    __tablename__ = "qauth_auth_identities"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("qauth_users.id", ondelete="CASCADE"))
    provider_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_sso_providers.id", ondelete="CASCADE")
    )
    subject: Mapped[str] = mapped_column(String(255))
    email: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (
        UniqueConstraint("provider_id", "subject", name="uq_qauth_identity_subject"),
        Index("ix_qauth_identity_user", "user_id"),
    )


class OidcClient(Base):
    """A product allowed to sign people in through this instance (provider mode)."""

    __tablename__ = "qauth_oidc_clients"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    client_id: Mapped[str] = mapped_column(String(64), unique=True)
    realm_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("qauth_realms.id", ondelete="RESTRICT"), index=True
    )  # the pool this app's people live in; a pool that still has apps cannot be deleted (DB-026)
    name: Mapped[str] = mapped_column(String(120))
    secret_hash: Mapped[str | None] = mapped_column(
        String(64), default=None
    )  # None: a public client
    redirect_uris: Mapped[list[str]] = mapped_column(JSON, default=list)
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    backchannel_logout_uri: Mapped[str | None] = mapped_column(String(500), default=None)
    # origins (`https://app.example.com`) whose pages may call the API from a browser (CORS)
    allowed_origins: Mapped[list[str]] = mapped_column(
        JSON, default=list, server_default=text("'[]'")
    )
    # where the links in the mail to this app's people lead: `{kind: template}` for kind in verify,
    # reset, invite, email_change; a template holds `{token}`. Missing: QAuth's own page.
    mail_links: Mapped[dict[str, str]] = mapped_column(
        JSON, default=dict, server_default=text("'{}'")
    )
    # where the app may send the browser after it ends the session here (RP-initiated logout)
    post_logout_redirect_uris: Mapped[list[str]] = mapped_column(
        JSON, default=list, server_default=text("'[]'")
    )
    # where the app is told when a person of its pool is created, disabled, enabled or deleted
    lifecycle_uri: Mapped[str | None] = mapped_column(String(500), default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # Per-project choices (see projects.py). Anything missing means "inherit the instance setting".
    policy: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class OidcGrant(Base):
    """Which sessions signed in to which client, so a logout here can tell that client."""

    __tablename__ = "qauth_oidc_grants"

    session_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_sessions.id", ondelete="CASCADE"), primary_key=True
    )
    client_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("qauth_oidc_clients.client_id", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (Index("ix_qauth_oidc_grants_client", "client_id"),)


class OidcRefreshToken(Base):
    """A refresh token an app holds (scope `offline_access`). It is bound to the sign-in it came
    from: it works while that session lives (using it counts as activity) and stops with it.
    Each use hands out a successor; a token used again after the short grace window means it was
    copied, so everything the app holds for that sign-in is withdrawn."""

    __tablename__ = "qauth_oidc_refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    session_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_sessions.id", ondelete="CASCADE")
    )
    client_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("qauth_oidc_clients.client_id", ondelete="CASCADE")
    )
    scope: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    replays: Mapped[int] = mapped_column(Integer, default=0)

    __table_args__ = (
        Index("ix_qauth_oidc_refresh_grant", "session_id", "client_id"),
        Index("ix_qauth_oidc_refresh_expires", "expires_at"),
        Index("ix_qauth_oidc_refresh_client", "client_id"),  # a client's delete cascades here
    )


class ProjectMember(Base):
    """A person's access to one project (an OIDC client). Without a row they cannot open it,
    unless the project is set to let everyone on the instance in."""

    __tablename__ = "qauth_project_members"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_users.id", ondelete="CASCADE"), primary_key=True
    )
    client_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("qauth_oidc_clients.client_id", ondelete="CASCADE"), primary_key=True
    )
    # administrator of this app: may manage its settings and its people. A plain flag, not a role:
    # what a person may do inside an app is the app's own business.
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    added_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, default=None)

    __table_args__ = (
        Index("ix_qauth_project_members_client", "client_id"),
        Index(  # erasure clears `added_by` (DB-325)
            "ix_qauth_project_members_added_by",
            "added_by",
            postgresql_where=text("added_by IS NOT NULL"),
            sqlite_where=text("added_by IS NOT NULL"),
        ),
    )


class PoolDomain(Base):
    """A company email domain a pool lists (for self sign-up, or as a provider's allowed domains),
    and whether its owner has proved it by publishing `token` in a DNS TXT record. A domain rule
    counts only for a verified domain."""

    __tablename__ = "qauth_pool_domains"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    realm_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("qauth_realms.id", ondelete="CASCADE")
    )
    domain: Mapped[str] = mapped_column(String(253))
    token: Mapped[str] = mapped_column(String(64))  # what is published in DNS
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (UniqueConstraint("realm_id", "domain", name="uq_qauth_pool_domain"),)


class ProjectMfa(Base):
    """A person's own authenticator app for one project: its own secret and recovery codes, so
    the QR code is different for every project."""

    __tablename__ = "qauth_project_mfa"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("qauth_users.id", ondelete="CASCADE"), primary_key=True
    )
    client_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("qauth_oidc_clients.client_id", ondelete="CASCADE"), primary_key=True
    )
    secret_enc: Mapped[str | None] = mapped_column(String(512), default=None)
    pending_enc: Mapped[str | None] = mapped_column(String(512), default=None)
    last_step: Mapped[int] = mapped_column(BigInteger, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    recovery: Mapped[list[str]] = mapped_column(JSON, default=list)  # hashes of unused codes
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (Index("ix_qauth_project_mfa_client", "client_id"),)


class IdempotencyKey(Base):
    """An `Idempotency-Key` a creating request used (API-328): who sent it (a hash of the credential),
    the key, a hash of what was asked, and, once the request succeeded, its answer for 24 hours. No
    route that shows a secret is covered, so no secret is kept here."""

    __tablename__ = "qauth_idempotency_keys"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    scope: Mapped[str] = mapped_column(String(64))
    key: Mapped[str] = mapped_column(String(255))
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[int | None] = mapped_column(Integer, default=None)  # none while it runs
    content_type: Mapped[str | None] = mapped_column(String(128), default=None)
    body: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)

    __table_args__ = (
        UniqueConstraint("scope", "key", name="uq_qauth_idempotency_scope_key"),
        Index("ix_qauth_idempotency_expires", "expires_at"),
    )


# Indexes that sort descending are made here, on the columns, so that alembic can compare them
# with what the database reports (a text expression cannot be compared on SQLite).
# DB-326: the sender's claim reads only pending rows, in this order
Index(
    "ix_qauth_outbox_claim",
    OutboxMessage.priority.desc(),
    OutboxMessage.next_attempt_at,
    OutboxMessage.created_at,
    postgresql_where=text("status = 'pending'"),
    sqlite_where=text("status = 'pending'"),
)
# DB-327: the user list, newest first inside one pool
Index("ix_qauth_users_realm_created", User.realm_id, User.created_at.desc(), User.id)
