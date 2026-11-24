# SPDX-License-Identifier: Apache-2.0
"""passkeys: security keys that can sign a person in without a password

Revision ID: 0009
Revises: 0008

Existing keys stay second factors (`passkey` is false): they were not made as discoverable,
user-verified credentials.
"""

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("qauth_webauthn_credentials") as batch:
        batch.add_column(
            sa.Column("passkey", sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table("qauth_webauthn_credentials") as batch:
        batch.drop_column("passkey")
