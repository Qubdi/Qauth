# SPDX-License-Identifier: Apache-2.0
"""purge and lookup indexes; per-pool outbox and invitations; directory-disabled flag

All additive: new indexes, and nullable or defaulted columns that need no table rewrite.

* DB-026 index on oidc_clients.realm_id; DB-068 index on oidc_refresh_tokens.client_id
* DB-029 the housekeeping purge predicates (sessions, throttle, known addresses and devices,
  email tokens, api tokens, invitations)
* DB-033 invitations by email and by project
* DB-067 partial index for the undelivered app events
* SEC-150 realm_id on outbox and invitations (None on older rows)
* SEC-173 users.disabled_by_directory (false on older rows: an administrator's, to be safe)

Revision ID: 0018
Revises: 0017
"""

import sqlalchemy as sa
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def _partial(where: str) -> dict[str, sa.TextClause]:
    return {"postgresql_where": sa.text(where), "sqlite_where": sa.text(where)}


# (name, table, columns, where)
INDEXES: tuple[tuple[str, str, list[str], str | None], ...] = (
    ("ix_qauth_oidc_clients_realm_id", "qauth_oidc_clients", ["realm_id"], None),
    ("ix_qauth_oidc_refresh_client", "qauth_oidc_refresh_tokens", ["client_id"], None),
    ("ix_qauth_sessions_revoked", "qauth_sessions", ["revoked_at"], "revoked_at IS NOT NULL"),
    ("ix_qauth_sessions_expires", "qauth_sessions", ["expires_at"], "expires_at IS NOT NULL"),
    ("ix_qauth_throttle_window", "qauth_throttle_counters", ["window_start"], None),
    ("ix_qauth_known_addresses_seen", "qauth_known_addresses", ["last_success"], None),
    ("ix_qauth_known_signals_seen", "qauth_known_signals", ["last_success"], None),
    ("ix_qauth_email_tokens_expires", "qauth_email_tokens", ["expires_at"], None),
    ("ix_qauth_api_tokens_expires", "qauth_api_tokens", ["expires_at"], "expires_at IS NOT NULL"),
    ("ix_qauth_invitations_email", "qauth_invitations", ["email"], "email IS NOT NULL"),
    ("ix_qauth_invitations_project", "qauth_invitations", ["project"], "project IS NOT NULL"),
    ("ix_qauth_invitations_expires", "qauth_invitations", ["expires_at"], None),
    (
        "ix_qauth_app_events_open",
        "qauth_app_events",
        ["client_id", "created_at"],
        "status IN ('pending', 'sending')",
    ),
)


def upgrade() -> None:
    op.add_column("qauth_outbox", sa.Column("realm_id", sa.Uuid(), nullable=True))
    op.add_column("qauth_invitations", sa.Column("realm_id", sa.Uuid(), nullable=True))
    op.add_column(
        "qauth_users",
        sa.Column(
            "disabled_by_directory", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    for name, table, cols, where in INDEXES:
        op.create_index(name, table, cols, **(_partial(where) if where else {}))


def downgrade() -> None:
    for name, table, _cols, _where in reversed(INDEXES):
        op.drop_index(name, table_name=table)
    for table, column in (
        ("qauth_users", "disabled_by_directory"),
        ("qauth_invitations", "realm_id"),
        ("qauth_outbox", "realm_id"),
    ):
        with op.batch_alter_table(table) as batch:  # SQLite cannot drop a column in place
            batch.drop_column(column)
