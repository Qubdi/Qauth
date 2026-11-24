# SPDX-License-Identifier: Apache-2.0
"""allowed origins per app: which websites may call the API from a browser (CORS)

Revision ID: 0014
Revises: 0013
"""

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.add_column(
            sa.Column("allowed_origins", sa.JSON(), nullable=False, server_default=sa.text("'[]'"))
        )


def downgrade() -> None:
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.drop_column("allowed_origins")
