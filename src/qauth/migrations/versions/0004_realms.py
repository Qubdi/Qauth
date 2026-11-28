# SPDX-License-Identifier: Apache-2.0
"""user pools (realms): email is unique per pool, and every app belongs to one pool

Revision ID: 0004
Revises: 0003

Existing people stay in the instance pool (QAuth's own). Every existing app gets a pool of its
own (a standalone one), so apps that were created before this revision keep working.
"""

import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

INSTANCE = "00000000-0000-0000-0000-000000000001"
_UQ = {"uq": "uq_%(table_name)s_%(column_0_name)s"}


def upgrade() -> None:
    realms = op.create_table(
        "qauth_realms",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("slug"),
    )
    bind = op.get_bind()
    dialect = bind.dialect.name

    # people: a pool id, and the email is unique inside a pool
    if dialect == "sqlite":
        with op.batch_alter_table("qauth_users", naming_convention=_UQ) as batch:
            batch.add_column(
                sa.Column(
                    "realm_id", sa.Uuid(), nullable=False, server_default=INSTANCE.replace("-", "")
                )
            )
            batch.drop_constraint("uq_qauth_users_email", "unique")
            batch.create_unique_constraint("uq_qauth_users_realm_email", ["realm_id", "email"])
    else:
        op.add_column(
            "qauth_users",
            sa.Column("realm_id", sa.Uuid(), nullable=False, server_default=INSTANCE),
        )
        op.execute("ALTER TABLE qauth_users DROP CONSTRAINT qauth_users_email_key")
        op.create_unique_constraint(
            "uq_qauth_users_realm_email", "qauth_users", ["realm_id", "email"]
        )

    # apps: each gets a pool of its own
    clients = bind.execute(sa.text("SELECT client_id, name FROM qauth_oidc_clients")).all()
    made: dict[str, uuid.UUID] = {}
    for client_id, name in clients:
        made[client_id] = uuid.uuid4()
        op.bulk_insert(
            realms,
            [
                {
                    "id": made[client_id],
                    "slug": f"app-{client_id}"[:64],
                    "name": name,
                    "kind": "standalone",
                    "created_at": datetime.now(UTC),
                }
            ],
        )
    if dialect == "sqlite":
        with op.batch_alter_table("qauth_oidc_clients") as batch:
            batch.add_column(sa.Column("realm_id", sa.Uuid(), nullable=True))
    else:
        op.add_column("qauth_oidc_clients", sa.Column("realm_id", sa.Uuid(), nullable=True))
    for client_id, realm_id in made.items():
        bind.execute(
            sa.text("UPDATE qauth_oidc_clients SET realm_id = :r WHERE client_id = :c").bindparams(
                sa.bindparam("r", type_=sa.Uuid()), c=client_id
            ),
            {"r": realm_id, "c": client_id},
        )
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.alter_column("realm_id", existing_type=sa.Uuid(), nullable=False)
        batch.create_foreign_key(
            "fk_qauth_oidc_clients_realm_id", "qauth_realms", ["realm_id"], ["id"]
        )


def downgrade() -> None:
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.drop_constraint("fk_qauth_oidc_clients_realm_id", "foreignkey")
        batch.drop_column("realm_id")
    # Postgres named the original constraint itself (qauth_users_email_key): bring that name back,
    # or upgrading again would fail on the drop (DB-047). SQLite names it through the convention.
    original = (
        "qauth_users_email_key"
        if op.get_bind().dialect.name == "postgresql"
        else "uq_qauth_users_email"
    )
    with op.batch_alter_table("qauth_users") as batch:
        batch.drop_constraint("uq_qauth_users_realm_email", "unique")
        batch.create_unique_constraint(original, ["email"])
        batch.drop_column("realm_id")
    op.drop_table("qauth_realms")
