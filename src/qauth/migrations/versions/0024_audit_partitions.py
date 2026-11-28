# SPDX-License-Identifier: Apache-2.0
"""audit log partitioned by month

* DB-073 `qauth_audit_log` becomes a table partitioned by `occurred_at`, one partition per month (Postgres
  only; SQLite keeps the plain table). Retention can then drop a whole old month instead of deleting it
  5000 rows at a time, and the indexes of a month in use stay small. The primary key becomes
  (id, occurred_at), because a partitioned table's key must contain the partition column; `id` still comes
  from the same sequence, so it stays unique.
* The rows are copied in one statement inside this migration: on a very large log run `qauth migrate` in a
  quiet period. Partitions are made from the oldest row to three months ahead, and a default partition
  catches anything outside them; `qauth maintenance` keeps adding months (see operations/audit_partitions.py).
* Grants on the old table are lost: run deploy/roles/apply-roles.sh again if you use separate database roles.

Revision ID: 0024
Revises: 0023
"""

from itertools import pairwise

import sqlalchemy as sa
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None

TABLE = "qauth_audit_log"
MONTHS_AHEAD = 3


def _indexes(bind: sa.Connection, table: str) -> list[tuple[str, str]]:
    """(name, CREATE INDEX statement) of every index of `table` except its primary key."""
    rows = bind.execute(
        sa.text(
            "SELECT i.indexname, i.indexdef FROM pg_indexes i WHERE i.schemaname = current_schema() "
            "AND i.tablename = :t AND i.indexname NOT IN ("
            "SELECT conname FROM pg_constraint WHERE conrelid = format('%I.%I', current_schema(), CAST(:t AS text))::regclass "
            "AND contype = 'p') ORDER BY i.indexname"
        ),
        {"t": table},
    )
    return [(r[0], r[1]) for r in rows]


def _month_starts(bind: sa.Connection) -> list[str]:
    """First day (UTC) of every month from the oldest row to MONTHS_AHEAD + 1 months past the newest (the last one only closes the range of the month before it)."""
    rows = bind.execute(
        sa.text(
            "SELECT to_char(m, 'YYYY-MM-DD') FROM generate_series("
            "date_trunc('month', coalesce((SELECT min(occurred_at) FROM qauth_audit_log_old), now()) AT TIME ZONE 'UTC'), "
            "date_trunc('month', greatest(coalesce((SELECT max(occurred_at) FROM qauth_audit_log_old), now()), now()) "
            f"AT TIME ZONE 'UTC') + interval '{MONTHS_AHEAD + 1} months', interval '1 month') AS m"
        )
    )
    return [r[0] for r in rows]


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    indexes = _indexes(bind, TABLE)
    op.execute(f"ALTER TABLE {TABLE} RENAME TO {TABLE}_old")
    pk = bind.execute(
        sa.text(
            "SELECT conname FROM pg_constraint WHERE conrelid = format('%I.%I', current_schema(), CAST(:t AS text))::regclass "
            "AND contype = 'p'"
        ),
        {"t": f"{TABLE}_old"},
    ).scalar_one()
    op.execute(f"ALTER TABLE {TABLE}_old RENAME CONSTRAINT {pk} TO {TABLE}_old_pkey")
    for name, _ in indexes:
        op.execute(f"ALTER INDEX {name} RENAME TO {name}_old")
    op.execute(
        f"CREATE TABLE {TABLE} (LIKE {TABLE}_old INCLUDING DEFAULTS INCLUDING CONSTRAINTS) "
        "PARTITION BY RANGE (occurred_at)"
    )
    op.execute(f"ALTER TABLE {TABLE} ADD PRIMARY KEY (id, occurred_at)")
    for _, definition in indexes:
        op.execute(definition)  # the same name and columns, now on the partitioned table
    op.execute(f"CREATE TABLE {TABLE}_default PARTITION OF {TABLE} DEFAULT")
    months = _month_starts(bind)
    for start, end in pairwise(months):  # one partition per consecutive pair
        name = f"{TABLE}_p{start[:4]}{start[5:7]}"
        op.execute(
            f"CREATE TABLE {name} PARTITION OF {TABLE} "
            f"FOR VALUES FROM ('{start} 00:00:00+00') TO ('{end} 00:00:00+00')"
        )
    op.execute(f"INSERT INTO {TABLE} SELECT * FROM {TABLE}_old")
    # the sequence belonged to the old table's column and would go with it
    op.execute(f"ALTER SEQUENCE {TABLE}_id_seq OWNED BY {TABLE}.id")
    op.execute(f"DROP TABLE {TABLE}_old")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    indexes = _indexes(bind, TABLE)
    op.execute(f"ALTER TABLE {TABLE} RENAME TO {TABLE}_parted")
    op.execute(f"ALTER TABLE {TABLE}_parted RENAME CONSTRAINT {TABLE}_pkey TO {TABLE}_parted_pkey")
    for name, _ in indexes:
        op.execute(f"ALTER INDEX {name} RENAME TO {name}_parted")
    op.execute(
        f"CREATE TABLE {TABLE} (LIKE {TABLE}_parted INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"
    )
    op.execute(f"ALTER TABLE {TABLE} ADD PRIMARY KEY (id)")
    op.execute(f"INSERT INTO {TABLE} SELECT * FROM {TABLE}_parted")
    for _, definition in indexes:
        op.execute(
            definition.replace(" ON ONLY ", " ON ")
        )  # a partitioned index is listed as ON ONLY
    op.execute(f"ALTER SEQUENCE {TABLE}_id_seq OWNED BY {TABLE}.id")
    op.execute(f"DROP TABLE {TABLE}_parted")
