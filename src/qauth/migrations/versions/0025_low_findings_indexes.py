# SPDX-License-Identifier: Apache-2.0
"""indexes for erasure, the queue claims and the user list

All additive indexes (built inside the migration, under the advisory lock `upgrade()` takes).

* DB-325 `qauth_app_events.user_id`, `qauth_outbox.to_address`, `qauth_project_members.added_by`
  (partial): erasure and export looked these up by scanning the table.
* DB-326 partial indexes on the pending rows in the order the claim queries sort them
  (outbox: priority DESC, next_attempt_at, created_at; app events: created_at).
* DB-327 `qauth_users (realm_id, created_at DESC, id)` for the user list.

Revision ID: 0025
Revises: 0024
"""

import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def _where(clause: str) -> dict[str, sa.TextClause]:
    return {"postgresql_where": sa.text(clause), "sqlite_where": sa.text(clause)}


def upgrade() -> None:
    op.create_index("ix_qauth_app_events_user", "qauth_app_events", ["user_id"])
    op.create_index("ix_qauth_outbox_to_address", "qauth_outbox", ["to_address"])
    op.create_index(
        "ix_qauth_project_members_added_by",
        "qauth_project_members",
        ["added_by"],
        **_where("added_by IS NOT NULL"),
    )
    op.create_index(
        "ix_qauth_outbox_claim",
        "qauth_outbox",
        [sa.text("priority DESC"), "next_attempt_at", "created_at"],
        **_where("status = 'pending'"),
    )
    op.create_index(
        "ix_qauth_app_events_claim",
        "qauth_app_events",
        ["created_at"],
        **_where("status = 'pending'"),
    )
    op.create_index(
        "ix_qauth_users_realm_created",
        "qauth_users",
        ["realm_id", sa.text("created_at DESC"), "id"],
    )


def downgrade() -> None:
    op.drop_index("ix_qauth_users_realm_created", table_name="qauth_users")
    op.drop_index("ix_qauth_app_events_claim", table_name="qauth_app_events")
    op.drop_index("ix_qauth_outbox_claim", table_name="qauth_outbox")
    op.drop_index("ix_qauth_project_members_added_by", table_name="qauth_project_members")
    op.drop_index("ix_qauth_outbox_to_address", table_name="qauth_outbox")
    op.drop_index("ix_qauth_app_events_user", table_name="qauth_app_events")
