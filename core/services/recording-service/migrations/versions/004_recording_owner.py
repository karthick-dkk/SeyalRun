"""Recording owner and host on the row (4.1)

Reads used to ask terminal-service who owned each recording (one call per row
in the list) and failed closed when it could not answer. The owner, host and
session metadata are now written at ingest. Nullable and backfilled by the
service at runtime (it needs terminal-service, which has its own database):
rows still empty fall back to the old lookup.

Revision ID: 004
Revises: 003
Create Date: 2026-12-07
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "004"
down_revision = "003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if "za_recordings" not in set(inspector.get_table_names()):
        return
    cols = {c["name"] for c in inspector.get_columns("za_recordings")}
    if "owner_user_id" not in cols:
        op.add_column("za_recordings", sa.Column("owner_user_id", sa.String(36), nullable=True))
        op.create_index("ix_za_recordings_owner_user_id", "za_recordings", ["owner_user_id"])
    if "host_id" not in cols:
        op.add_column("za_recordings", sa.Column("host_id", sa.String(36), nullable=True))
        op.create_index("ix_za_recordings_host_id", "za_recordings", ["host_id"])
    if "session_meta" not in cols:
        op.add_column("za_recordings", sa.Column("session_meta", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_index("ix_za_recordings_host_id", "za_recordings")
    op.drop_column("za_recordings", "host_id")
    op.drop_index("ix_za_recordings_owner_user_id", "za_recordings")
    op.drop_column("za_recordings", "owner_user_id")
    op.drop_column("za_recordings", "session_meta")
