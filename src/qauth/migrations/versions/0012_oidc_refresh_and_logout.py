# SPDX-License-Identifier: Apache-2.0
"""OpenID Connect for real apps: refresh tokens (scope `offline_access`) and where an app may send
the browser after it ends the session here (RP-initiated logout)

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.add_column(
            sa.Column(
                "post_logout_redirect_uris",
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'[]'"),
            )
        )
    op.create_table(
        "qauth_oidc_refresh_tokens",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "session_id",
            sa.Uuid(),
            sa.ForeignKey("qauth_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "client_id",
            sa.String(64),
            sa.ForeignKey("qauth_oidc_clients.client_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scope", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("replays", sa.Integer(), nullable=False),
    )
    op.create_index(
        "ix_qauth_oidc_refresh_grant", "qauth_oidc_refresh_tokens", ["session_id", "client_id"]
    )
    op.create_index("ix_qauth_oidc_refresh_expires", "qauth_oidc_refresh_tokens", ["expires_at"])


def downgrade() -> None:
    op.drop_table("qauth_oidc_refresh_tokens")
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.drop_column("post_logout_redirect_uris")
