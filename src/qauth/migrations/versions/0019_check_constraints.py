# SPDX-License-Identifier: Apache-2.0
"""CHECK constraints on state columns and counters (DB-069)

Postgres only, and added NOT VALID: they hold for every row written from now on, and Postgres
does not scan the existing rows, so the migration is instant on large tables and cannot fail on
data an older version wrote. An operator who wants them proven for old rows runs
`ALTER TABLE <table> VALIDATE CONSTRAINT <name>` at a quiet moment. SQLite (tests, tiny setups)
would have to rebuild every table to add a constraint, so it keeps relying on the application.

Revision ID: 0019
Revises: 0018
"""

from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None

CHECKS: tuple[tuple[str, str, str], ...] = (
    ("ck_qauth_users_status", "qauth_users", "status IN ('active', 'disabled')"),
    (
        "ck_qauth_outbox_status",
        "qauth_outbox",
        "status IN ('pending', 'sending', 'sent', 'failed')",
    ),
    (
        "ck_qauth_app_events_status",
        "qauth_app_events",
        "status IN ('pending', 'sending', 'done', 'failed')",
    ),
    ("ck_qauth_invitations_uses", "qauth_invitations", "uses >= 0 AND max_uses >= 1"),
    ("ck_qauth_throttle_count", "qauth_throttle_counters", "count >= 0"),
    ("ck_qauth_refresh_replays", "qauth_refresh_tokens", "replays >= 0"),
)


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for name, table, expr in CHECKS:
        op.execute(f"ALTER TABLE {table} ADD CONSTRAINT {name} CHECK ({expr}) NOT VALID")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for name, table, _expr in reversed(CHECKS):
        op.execute(f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {name}")
