# SPDX-License-Identifier: Apache-2.0
"""trigram indexes for the user search (DB-035)

Postgres only. The administrators' search (`ILIKE '%text%'` on email and display name) cannot use a
plain index; a GIN trigram index can. `pg_trgm` is a trusted extension, so the database owner can
create it. If the role may not, the migration skips the indexes (the search still works, by
scanning) and says so in the log; create the extension as a superuser and run
`CREATE INDEX ... USING gin (email gin_trgm_ops)` by hand, or re-run the migration.
SQLite (tests, tiny setups) has nothing to add.

Revision ID: 0022
Revises: 0021
"""

import logging

from alembic import op
from sqlalchemy.exc import DBAPIError

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None

log = logging.getLogger("alembic.runtime.migration")

INDEXES = (
    ("ix_qauth_users_email_trgm", "email"),
    ("ix_qauth_users_name_trgm", "display_name"),
)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    try:
        with bind.begin_nested():  # a refused CREATE EXTENSION must not abort the migration
            op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    except DBAPIError:
        log.warning("0022: pg_trgm is not available to this role; user search is unindexed")
        return
    for name, column in INDEXES:
        op.execute(
            f"CREATE INDEX IF NOT EXISTS {name} ON qauth_users USING gin ({column} gin_trgm_ops)"
        )


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for name, _column in INDEXES:
        op.execute(f"DROP INDEX IF EXISTS {name}")
