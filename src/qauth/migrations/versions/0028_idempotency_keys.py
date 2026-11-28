# SPDX-License-Identifier: Apache-2.0
"""Idempotency-Key answers for creating requests

API-328: a repeated creating POST with the same key returns the first answer for 24 hours.

Revision ID: 0028
Revises: 0027
"""

import sqlalchemy as sa
from alembic import op

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "qauth_idempotency_keys",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("scope", sa.String(64), nullable=False),
        sa.Column("key", sa.String(255), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("status", sa.Integer(), nullable=True),
        sa.Column("content_type", sa.String(128), nullable=True),
        sa.Column("body", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("scope", "key", name="uq_qauth_idempotency_scope_key"),
    )
    op.create_index("ix_qauth_idempotency_expires", "qauth_idempotency_keys", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_qauth_idempotency_expires", table_name="qauth_idempotency_keys")
    op.drop_table("qauth_idempotency_keys")
