# SPDX-License-Identifier: Apache-2.0
"""domain ownership proof: the email domains of a pool and whether they are verified

Revision ID: 0011
Revises: 0010

A domain listed for self sign-up or as a provider's allowed domains counts only once its owner has
published a DNS TXT record. Domains already listed are tracked from the first time they are read
and start as "not verified".
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "qauth_pool_domains",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "realm_id",
            sa.Uuid(),
            sa.ForeignKey("qauth_realms.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("domain", sa.String(253), nullable=False),
        sa.Column("token", sa.String(64), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("realm_id", "domain", name="uq_qauth_pool_domain"),
    )


def downgrade() -> None:
    op.drop_table("qauth_pool_domains")
