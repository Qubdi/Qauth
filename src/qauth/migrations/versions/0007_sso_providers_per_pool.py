# SPDX-License-Identifier: Apache-2.0
"""single sign-on providers belong to a pool

Revision ID: 0007
Revises: 0006

Existing providers belong to QAuth's own pool. A group or an app can now connect its own provider,
and a person who signs in through it is looked up (or invited) in that pool only.
"""

# SPDX-License-Identifier: Apache-2.0
import uuid

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

INSTANCE = "00000000-0000-0000-0000-000000000001"


def upgrade() -> None:
    default = INSTANCE.replace("-", "") if op.get_bind().dialect.name == "sqlite" else INSTANCE
    with op.batch_alter_table("qauth_sso_providers") as batch:
        batch.add_column(sa.Column("realm_id", sa.Uuid(), nullable=False, server_default=default))
        batch.create_index("ix_qauth_sso_providers_realm", ["realm_id"])


def downgrade() -> None:
    # deleting the providers of pools would also remove the identities linked through them (DB-050)
    pool_providers = (
        op.get_bind()
        .execute(
            sa.text("SELECT count(*) FROM qauth_sso_providers WHERE realm_id <> :i").bindparams(
                sa.bindparam("i", uuid.UUID(INSTANCE), type_=sa.Uuid())
            )
        )
        .scalar()
    )
    if pool_providers:
        raise RuntimeError(
            "cannot downgrade 0007: pools have sign-in providers of their own; remove them first"
        )
    # a typed parameter: Postgres will not compare a uuid column with text
    op.execute(
        sa.text("DELETE FROM qauth_sso_providers WHERE realm_id <> :i").bindparams(
            sa.bindparam("i", uuid.UUID(INSTANCE), type_=sa.Uuid())
        )
    )
    with op.batch_alter_table("qauth_sso_providers") as batch:
        batch.drop_index("ix_qauth_sso_providers_realm")
        batch.drop_column("realm_id")
