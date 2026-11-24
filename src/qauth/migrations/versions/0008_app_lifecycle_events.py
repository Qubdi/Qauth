# SPDX-License-Identifier: Apache-2.0
"""tell an app when a person of its pool is created, disabled, enabled or deleted

Revision ID: 0008
Revises: 0007

An app may register a `lifecycle_uri`. Changes to people are written to `qauth_app_events` in the
same transaction as the change and delivered from there, with retries.
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.add_column(sa.Column("lifecycle_uri", sa.String(500), nullable=True))
    op.create_table(
        "qauth_app_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "client_id",
            sa.String(64),
            sa.ForeignKey("qauth_oidc_clients.client_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("realm_id", sa.Uuid(), nullable=False),
        sa.Column("event", sa.String(32), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_error", sa.String(300), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_qauth_app_events_due", "qauth_app_events", ["status", "next_attempt_at"])
    op.create_index("ix_qauth_app_events_client", "qauth_app_events", ["client_id", "created_at"])


def downgrade() -> None:
    op.drop_table("qauth_app_events")
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.drop_column("lifecycle_uri")
