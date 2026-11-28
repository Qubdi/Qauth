# SPDX-License-Identifier: Apache-2.0
"""index for pruning used refresh tokens

DB-324: `_forget_old_tokens` sorts a session's used refresh tokens by `used_at` on every refresh;
`(session_id, used_at)` lets the planner read them in order. It replaces `ix_qauth_refresh_session`,
whose column it starts with (the foreign key lookups still use it).

Revision ID: 0026
Revises: 0025
"""

from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_qauth_refresh_session_used", "qauth_refresh_tokens", ["session_id", "used_at"]
    )
    op.drop_index("ix_qauth_refresh_session", table_name="qauth_refresh_tokens")


def downgrade() -> None:
    op.create_index("ix_qauth_refresh_session", "qauth_refresh_tokens", ["session_id"])
    op.drop_index("ix_qauth_refresh_session_used", table_name="qauth_refresh_tokens")
