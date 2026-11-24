# SPDX-License-Identifier: Apache-2.0
"""at most one active signing key

Revision ID: 0003
Revises: 0002

If two processes rotated at the same moment, an older install may hold several active keys. The
newest one stays active and the others are made inactive (they stay in the ring and keep
verifying) before the unique index is built.
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

INDEX = "uq_qauth_signing_keys_active"


def upgrade() -> None:
    op.execute(
        "UPDATE qauth_signing_keys SET active = false WHERE active AND kid <> "
        "(SELECT kid FROM qauth_signing_keys WHERE active ORDER BY created_at DESC, kid LIMIT 1)"
    )
    op.create_index(
        INDEX,
        "qauth_signing_keys",
        ["active"],
        unique=True,
        postgresql_where=sa.text("active"),
        sqlite_where=sa.text("active"),
    )


def downgrade() -> None:
    op.drop_index(INDEX, table_name="qauth_signing_keys")
