# SPDX-License-Identifier: Apache-2.0
"""a pool on every audit row, and signing keys per pool

Revision ID: 0006
Revises: 0005

Existing audit rows and signing keys belong to QAuth's own pool. Each pool gets its own signing
key (made when it is first needed), so a token of one pool does not verify with another pool's keys.
"""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

INSTANCE = "00000000-0000-0000-0000-000000000001"
INDEX = "uq_qauth_signing_keys_active"


def _default(dialect: str) -> str:
    return INSTANCE.replace("-", "") if dialect == "sqlite" else INSTANCE


def upgrade() -> None:
    dialect = op.get_bind().dialect.name
    default = _default(dialect)
    with op.batch_alter_table("qauth_audit_log") as batch:
        batch.add_column(
            sa.Column("realm_id", sa.Uuid(), nullable=False, server_default=default)
        )
        batch.create_index("ix_qauth_audit_realm", ["realm_id", "id"])
    op.drop_index(INDEX, table_name="qauth_signing_keys")
    with op.batch_alter_table("qauth_signing_keys") as batch:
        batch.add_column(
            sa.Column("realm_id", sa.Uuid(), nullable=False, server_default=default)
        )
    op.create_index(
        INDEX,
        "qauth_signing_keys",
        ["realm_id"],
        unique=True,
        postgresql_where=sa.text("active"),
        sqlite_where=sa.text("active"),
    )


def downgrade() -> None:
    op.drop_index(INDEX, table_name="qauth_signing_keys")
    with op.batch_alter_table("qauth_signing_keys") as batch:
        batch.drop_column("realm_id")
    op.create_index(
        INDEX,
        "qauth_signing_keys",
        ["active"],
        unique=True,
        postgresql_where=sa.text("active"),
        sqlite_where=sa.text("active"),
    )
    with op.batch_alter_table("qauth_audit_log") as batch:
        batch.drop_index("ix_qauth_audit_realm")
        batch.drop_column("realm_id")
