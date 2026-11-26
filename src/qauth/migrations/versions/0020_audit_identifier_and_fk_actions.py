# SPDX-License-Identifier: Apache-2.0
"""audit identifier column and index; explicit ON DELETE on oidc_clients.realm_id

* DB-030 `qauth_audit_log.identifier_hash`: a copy of `details.identifier_hash` (the keyed hash of
  a failed sign-in's identifier) in an indexed column, so an account erasure finds its rows by
  index instead of scanning the whole table. Existing rows are filled in batches of 20000 ids.
  Run this migration before the new code writes: a row an older copy writes during a rolling
  deploy has no value in the column and is missed by an erasure until the next backfill (run
  `UPDATE qauth_audit_log SET identifier_hash = details->>'identifier_hash' WHERE identifier_hash
  IS NULL AND details->>'identifier_hash' IS NOT NULL` once all copies are new).
* DB-026 `oidc_clients.realm_id` foreign key: ON DELETE RESTRICT, said out loud (it was the
  default NO ACTION). A pool that still has apps cannot be deleted.

Revision ID: 0020
Revises: 0019
"""

import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None

BATCH = 20000


def _backfill() -> None:
    bind = op.get_bind()
    expr = (
        "details->>'identifier_hash'"
        if bind.dialect.name == "postgresql"
        else "json_extract(details, '$.identifier_hash')"
    )
    top = bind.execute(sa.text("SELECT max(id) FROM qauth_audit_log")).scalar() or 0
    for low in range(0, top + 1, BATCH):
        bind.execute(
            sa.text(
                f"UPDATE qauth_audit_log SET identifier_hash = {expr} "
                f"WHERE id > :lo AND id <= :hi AND {expr} IS NOT NULL"
            ),
            {"lo": low, "hi": low + BATCH},
        )


def upgrade() -> None:
    op.add_column("qauth_audit_log", sa.Column("identifier_hash", sa.String(128), nullable=True))
    _backfill()
    op.create_index(
        "ix_qauth_audit_identifier",
        "qauth_audit_log",
        ["identifier_hash"],
        postgresql_where=sa.text("identifier_hash IS NOT NULL"),
        sqlite_where=sa.text("identifier_hash IS NOT NULL"),
    )
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.drop_constraint("fk_qauth_oidc_clients_realm_id", "foreignkey")
        batch.create_foreign_key(
            "fk_qauth_oidc_clients_realm_id",
            "qauth_realms",
            ["realm_id"],
            ["id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    with op.batch_alter_table("qauth_oidc_clients") as batch:
        batch.drop_constraint("fk_qauth_oidc_clients_realm_id", "foreignkey")
        batch.create_foreign_key(
            "fk_qauth_oidc_clients_realm_id", "qauth_realms", ["realm_id"], ["id"]
        )
    op.drop_index("ix_qauth_audit_identifier", table_name="qauth_audit_log")
    with op.batch_alter_table("qauth_audit_log") as batch:
        batch.drop_column("identifier_hash")
