# SPDX-License-Identifier: Apache-2.0
"""mail links that point to the app: where verification, reset, invitation and email-change links lead

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.add_column(
            sa.Column("mail_links", sa.JSON(), nullable=False, server_default=sa.text("'{}'"))
        )


def downgrade() -> None:
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.drop_column("mail_links")
