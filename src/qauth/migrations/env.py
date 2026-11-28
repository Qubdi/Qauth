# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

import sqlalchemy as sa
from alembic import context

from qauth.models import Base
from qauth.types import UTCDateTime

VERSION_TABLE = "qauth_alembic_version"


def render_item(type_: str, obj: Any, autogen_context: Any) -> str | bool:
    if type_ == "type" and isinstance(obj, UTCDateTime):
        autogen_context.imports.add("import sqlalchemy as sa")
        return "sa.DateTime(timezone=True)"
    return False


def run() -> None:
    connection: sa.Connection | None = context.config.attributes.get("connection")
    if connection is None:
        raise RuntimeError("qauth migrations need a connection; offline mode is not supported")
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        version_table=VERSION_TABLE,
        include_object=lambda obj, name, type_, reflected, compare_to: (
            not (type_ == "table" and not (name or "").startswith("qauth_"))
            and not (name or "").endswith(
                "_trgm"
            )  # 0022's GIN indexes are made by hand, not by a model
            # DB-073: the monthly partitions of the audit log (and their indexes) are not models
            and not (
                getattr(obj if type_ == "table" else getattr(obj, "table", None), "name", "") or ""
            ).startswith("qauth_audit_log_")
        ),
        compare_type=True,
        render_item=render_item,
    )
    with context.begin_transaction():
        context.run_migrations()


run()
