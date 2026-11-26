# SPDX-License-Identifier: Apache-2.0
"""foreign keys on project and invitation links, and the indexes the queries need

Revision ID: 0002
Revises: 0001

Rows that would break a new foreign key (a project link whose project is gone, a redemption
whose person is gone) are removed first. On Postgres the keys are added NOT VALID (checked for
every new row at once) and validated afterwards by `migrate()` outside the migration transaction
(DB-048); a product that runs `upgrade(connection)` itself calls `validate_constraints` later.
The deletes are not undone by a downgrade (DB-051). SQLite cannot add constraints to an existing table;
it rebuilds the tables through Alembic batch mode.
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

_PROJECT_TABLES = ("qauth_oidc_grants", "qauth_project_members", "qauth_project_mfa")


def _add_fk(name: str, table: str, column: str, target: str, target_col: str) -> None:
    op.execute(
        f"ALTER TABLE {table} ADD CONSTRAINT {name} FOREIGN KEY ({column}) "
        f"REFERENCES {target} ({target_col}) ON DELETE CASCADE NOT VALID"
    )
    # DB-048: not validated here. VALIDATE needs a long scan, and inside this transaction it would
    # keep the ADD's lock for all of it; `migrate()` validates afterwards, outside the transaction
    # (`qauth.migrations.validate_constraints`), taking only a lock that lets reads and writes run.


_NAMING = {"fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"}


def _sqlite_fks() -> None:
    for table in _PROJECT_TABLES:
        with op.batch_alter_table(table, naming_convention=_NAMING) as batch:
            batch.create_foreign_key(
                f"fk_{table}_client_id",
                "qauth_oidc_clients",
                ["client_id"],
                ["client_id"],
                ondelete="CASCADE",
            )
    with op.batch_alter_table("qauth_invitation_redemptions", naming_convention=_NAMING) as batch:
        batch.drop_constraint(
            "fk_qauth_invitation_redemptions_invitation_id_qauth_invitations", "foreignkey"
        )
        batch.create_foreign_key(
            "fk_qauth_redemptions_invitation_id",
            "qauth_invitations",
            ["invitation_id"],
            ["id"],
            ondelete="CASCADE",
        )
        batch.create_foreign_key(
            "fk_qauth_redemptions_user_id",
            "qauth_users",
            ["user_id"],
            ["id"],
            ondelete="CASCADE",
        )


def _sqlite_drop_fks() -> None:
    for table in _PROJECT_TABLES:
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(f"fk_{table}_client_id", "foreignkey")
    with op.batch_alter_table("qauth_invitation_redemptions") as batch:
        batch.drop_constraint("fk_qauth_redemptions_invitation_id", "foreignkey")
        batch.drop_constraint("fk_qauth_redemptions_user_id", "foreignkey")
        batch.create_foreign_key(
            "fk_qauth_invitation_redemptions_invitation_id_qauth_invitations",
            "qauth_invitations",
            ["invitation_id"],
            ["id"],
        )


def upgrade() -> None:
    pg = op.get_bind().dialect.name == "postgresql"

    for table in _PROJECT_TABLES:
        op.execute(
            f"DELETE FROM {table} WHERE client_id NOT IN (SELECT client_id FROM qauth_oidc_clients)"
        )
    op.execute("DELETE FROM qauth_invitation_redemptions WHERE user_id NOT IN "
               "(SELECT id FROM qauth_users)")

    if pg:
        for table in _PROJECT_TABLES:
            _add_fk(f"fk_{table}_client_id", table, "client_id", "qauth_oidc_clients", "client_id")
        _add_fk(
            "fk_qauth_redemptions_user_id",
            "qauth_invitation_redemptions",
            "user_id",
            "qauth_users",
            "id",
        )
        op.execute(
            "ALTER TABLE qauth_invitation_redemptions "
            "DROP CONSTRAINT qauth_invitation_redemptions_invitation_id_fkey"
        )
        _add_fk(
            "fk_qauth_redemptions_invitation_id",
            "qauth_invitation_redemptions",
            "invitation_id",
            "qauth_invitations",
            "id",
        )
    else:
        _sqlite_fks()

    op.create_index("ix_qauth_oidc_grants_client", "qauth_oidc_grants", ["client_id"])
    op.create_index("ix_qauth_project_members_client", "qauth_project_members", ["client_id"])
    op.create_index("ix_qauth_project_mfa_client", "qauth_project_mfa", ["client_id"])
    op.create_index("ix_qauth_redemptions_user", "qauth_invitation_redemptions", ["user_id"])
    op.create_index("ix_qauth_audit_event_time", "qauth_audit_log", ["event", "occurred_at"])
    op.create_index("ix_qauth_audit_actor", "qauth_audit_log", ["actor_id", "id"])
    op.create_index("ix_qauth_audit_target", "qauth_audit_log", ["target_id", "id"])
    # (event, occurred_at) serves every query the single-column event index served
    op.drop_index("ix_qauth_audit_log_event", table_name="qauth_audit_log")
    op.create_index(
        "ix_qauth_sessions_active",
        "qauth_sessions",
        ["user_id"],
        postgresql_where=sa.text("revoked_at IS NULL"),
        sqlite_where=sa.text("revoked_at IS NULL"),
    )


def downgrade() -> None:
    from qauth.migrations import require_data_loss_ok

    require_data_loss_ok('the orphan rows its upgrade deleted')  # DB-051
    pg = op.get_bind().dialect.name == "postgresql"
    op.drop_index("ix_qauth_sessions_active", table_name="qauth_sessions")
    op.create_index("ix_qauth_audit_log_event", "qauth_audit_log", ["event"])
    op.drop_index("ix_qauth_audit_target", table_name="qauth_audit_log")
    op.drop_index("ix_qauth_audit_actor", table_name="qauth_audit_log")
    op.drop_index("ix_qauth_audit_event_time", table_name="qauth_audit_log")
    op.drop_index("ix_qauth_redemptions_user", table_name="qauth_invitation_redemptions")
    op.drop_index("ix_qauth_project_mfa_client", table_name="qauth_project_mfa")
    op.drop_index("ix_qauth_project_members_client", table_name="qauth_project_members")
    op.drop_index("ix_qauth_oidc_grants_client", table_name="qauth_oidc_grants")
    if pg:
        op.execute(
            "ALTER TABLE qauth_invitation_redemptions "
            "DROP CONSTRAINT fk_qauth_redemptions_invitation_id"
        )
        op.execute(
            "ALTER TABLE qauth_invitation_redemptions "
            "ADD CONSTRAINT qauth_invitation_redemptions_invitation_id_fkey "
            "FOREIGN KEY (invitation_id) REFERENCES qauth_invitations (id)"
        )
        op.execute(
            "ALTER TABLE qauth_invitation_redemptions DROP CONSTRAINT fk_qauth_redemptions_user_id"
        )
        for table in _PROJECT_TABLES:
            op.execute(f"ALTER TABLE {table} DROP CONSTRAINT fk_{table}_client_id")
    else:
        _sqlite_drop_fks()
