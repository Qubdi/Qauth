# SPDX-License-Identifier: Apache-2.0
"""single sign-on providers can create accounts on first sign-in, for their allowed domains

Revision ID: 0016
Revises: 0015
"""

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("qauth_sso_providers") as batch:
        batch.add_column(
            sa.Column("auto_create", sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table("qauth_sso_providers") as batch:
        batch.drop_column("auto_create")
