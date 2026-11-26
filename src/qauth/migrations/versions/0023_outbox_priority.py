# SPDX-License-Identifier: Apache-2.0
"""outbox priority

* SRV-301 `qauth_outbox.priority`: 1 for mail a person is waiting for (a password reset), 0 for the
  rest. The sender takes higher priority first, so a flood of other mail cannot delay a reset link.

Revision ID: 0023
Revises: 0022
"""

import sqlalchemy as sa
from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("qauth_outbox") as batch:
        batch.add_column(sa.Column("priority", sa.Integer(), nullable=False, server_default="0"))


def downgrade() -> None:
    with op.batch_alter_table("qauth_outbox") as batch:
        batch.drop_column("priority")
