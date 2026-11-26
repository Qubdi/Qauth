# SPDX-License-Identifier: Apache-2.0
"""One-statement insert-or-update (INSERT ... ON CONFLICT), for rows that only record "seen at"."""

from __future__ import annotations

from typing import Any

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value


async def touch(session: AsyncSession, model: Any, keys: dict[str, Any], **values: Any) -> None:
    """Insert the row `keys` (with `values`), or set `values` on it when it exists. One round trip,
    no savepoint, and two requests racing for the same row cannot fail each other (DB-070)."""
    insert = pg_insert if session.get_bind().dialect.name == "postgresql" else sqlite_insert
    stmt = insert(model).values(**keys, **values)
    await session.execute(stmt.on_conflict_do_update(index_elements=list(keys), set_=values))
    for obj in [o for o in session.identity_map.values() if isinstance(o, model)]:
        if all(getattr(obj, k) == v for k, v in keys.items()):
            for name, value in values.items():  # a copy loaded earlier must not show the old time
                set_committed_value(obj, name, value)


async def insert_if_absent(session: AsyncSession, model: Any, **values: Any) -> bool:
    """INSERT ... ON CONFLICT DO NOTHING: True when this call made the row, False when it already
    existed (another request won). No savepoint, so a cold key costs one statement, not three
    (DB-070)."""
    insert = pg_insert if session.get_bind().dialect.name == "postgresql" else sqlite_insert
    result = await session.execute(insert(model).values(**values).on_conflict_do_nothing())
    return bool(result.rowcount)  # type: ignore[attr-defined]
