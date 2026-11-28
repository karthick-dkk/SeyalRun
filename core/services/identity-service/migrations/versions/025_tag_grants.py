"""Access by tag: tag selectors on access rules and on host tree viewers.

* za_authorizations.host_tag_selectors — JSON list of canonical selectors
  ("app=payments,env=prod"), the tag counterpart of host_group_ids. Added
  nullable without a server default (MySQL refuses a literal default on JSON),
  then existing rows are set to an empty list.
* za_host_group_viewers.tag_selector — a viewer row is scoped to a host group OR
  a tag selector, so host_group_id becomes nullable. Exactly one is set
  (enforced in the API).

Downgrade removes tag-scoped viewer rows first (they have no host group and
could not satisfy the restored NOT NULL), then the columns. A rule that granted
only by tag would cover nothing after a downgrade — it narrows, never widens.

Revision ID: 025
Revises: 024
Create Date: 2026-11-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "025"
down_revision = "024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    cols = {c["name"] for c in insp.get_columns("za_authorizations")}
    if "host_tag_selectors" not in cols:
        op.add_column("za_authorizations", sa.Column("host_tag_selectors", sa.JSON(), nullable=True))
        op.execute("UPDATE za_authorizations SET host_tag_selectors = '[]'")

    vcols = {c["name"] for c in insp.get_columns("za_host_group_viewers")}
    if "tag_selector" not in vcols:
        op.add_column("za_host_group_viewers", sa.Column("tag_selector", sa.String(2000), nullable=True))
    op.alter_column("za_host_group_viewers", "host_group_id", existing_type=sa.String(36), nullable=True)


def downgrade() -> None:
    op.execute("DELETE FROM za_host_group_viewers WHERE host_group_id IS NULL")
    op.alter_column("za_host_group_viewers", "host_group_id", existing_type=sa.String(36), nullable=False)
    op.drop_column("za_host_group_viewers", "tag_selector")
    op.drop_column("za_authorizations", "host_tag_selectors")
