"""Host tags: key=value labels on hosts and host groups.

Two small link tables rather than a JSON column, so "one value per key" is the
primary key itself — (host_id, tag_key) / (group_id, tag_key) — on PostgreSQL and MySQL
alike, and "which hosts carry env=prod" is an indexed lookup. Columns are
tag_key/tag_value, not key/value: KEY is a reserved word in MySQL. ON DELETE CASCADE:
a tag is part of its host or group and goes with it.

Nothing is tagged by this migration, so no grant changes meaning.

Revision ID: 015
Revises: 014
Create Date: 2026-11-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "015"
down_revision = "014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "za_host_tags" not in tables:
        op.create_table(
            "za_host_tags",
            sa.Column("host_id", sa.String(36), sa.ForeignKey("za_hosts.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("tag_key", sa.String(63), primary_key=True),
            sa.Column("tag_value", sa.String(128), nullable=False),
        )
        op.create_index("ix_za_host_tags_key_value", "za_host_tags", ["tag_key", "tag_value"])
    if "za_host_group_tags" not in tables:
        op.create_table(
            "za_host_group_tags",
            sa.Column("group_id", sa.String(36), sa.ForeignKey("za_host_groups.id", ondelete="CASCADE"),
                      primary_key=True),
            sa.Column("tag_key", sa.String(63), primary_key=True),
            sa.Column("tag_value", sa.String(128), nullable=False),
        )
        op.create_index("ix_za_host_group_tags_key_value", "za_host_group_tags", ["tag_key", "tag_value"])


def downgrade() -> None:
    op.drop_table("za_host_group_tags")
    op.drop_table("za_host_tags")
