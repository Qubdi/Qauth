# SPDX-License-Identifier: Apache-2.0
"""password rules on each pool of people

Revision ID: 0005
Revises: 0004

Every pool carries its own full set of password rules. Pools that exist already start with an
empty set, which means "the instance's values" until someone edits it.
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("qauth_realms") as batch:
        batch.add_column(
            sa.Column("password_rules", sa.JSON(), nullable=False, server_default=sa.text("'{}'"))
        )


def downgrade() -> None:
    with op.batch_alter_table("qauth_realms") as batch:
        batch.drop_column("password_rules")
