# SPDX-License-Identifier: Apache-2.0
"""retry queue for erasure notices to audit sinks

PRIV-303: a `privacy.erasure` notice a sink could not take was sent once and lost. It is now kept
here until the sink takes it or it is too old, and then deleted.

Revision ID: 0027
Revises: 0026
"""

import sqlalchemy as sa
from alembic import op

from qauth.types import UTCDateTime

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "qauth_sink_erasure_notices",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("sink_name", sa.String(64), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("next_attempt_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_qauth_sink_erasure_next", "qauth_sink_erasure_notices", ["next_attempt_at"])


def downgrade() -> None:
    op.drop_index("ix_qauth_sink_erasure_next", table_name="qauth_sink_erasure_notices")
    op.drop_table("qauth_sink_erasure_notices")
