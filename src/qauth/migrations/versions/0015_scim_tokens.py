# SPDX-License-Identifier: Apache-2.0
"""SCIM provisioning: a key per pool of people for a company directory

Revision ID: 0015
Revises: 0014
"""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "qauth_scim_tokens",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("realm_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_qauth_scim_tokens_realm", "qauth_scim_tokens", ["realm_id"])


def downgrade() -> None:
    op.drop_index("ix_qauth_scim_tokens_realm", table_name="qauth_scim_tokens")
    op.drop_table("qauth_scim_tokens")
