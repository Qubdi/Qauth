# SPDX-License-Identifier: Apache-2.0
"""indexes for the rest of the maintenance purge predicates

* DB-029: the purge reads sessions by `last_seen_at` (idle), email tokens by `used_at`, API tokens
  and invitations by `revoked_at`. Each had no index, so every run scanned the table. The three
  nullable columns get partial indexes (only dead rows are indexed).

Revision ID: 0021
Revises: 0020
"""

import sqlalchemy as sa
from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None

# (name, table, column, partial?)
INDEXES = (
    ("ix_qauth_sessions_last_seen", "qauth_sessions", "last_seen_at", False),
    ("ix_qauth_email_tokens_used", "qauth_email_tokens", "used_at", True),
    ("ix_qauth_api_tokens_revoked", "qauth_api_tokens", "revoked_at", True),
    ("ix_qauth_invitations_revoked", "qauth_invitations", "revoked_at", True),
)


def upgrade() -> None:
    for name, table, column, partial in INDEXES:
        where = {}
        if partial:
            clause = sa.text(f"{column} IS NOT NULL")
            where = {"postgresql_where": clause, "sqlite_where": clause}
        op.create_index(name, table, [column], **where)


def downgrade() -> None:
    for name, table, _column, _partial in reversed(INDEXES):
        op.drop_index(name, table_name=table)
