# SPDX-License-Identifier: Apache-2.0
"""known devices and countries of a person, for risk-based sign-in

Revision ID: 0017
Revises: 0016
"""

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "qauth_known_signals",
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("qauth_users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("value_hash", sa.String(64), nullable=False),
        sa.Column("last_success", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("user_id", "kind", "value_hash"),
    )


def downgrade() -> None:
    op.drop_table("qauth_known_signals")
