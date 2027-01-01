"""posture-service 4.3: what people record on a compliance control, and snapshots.

Revision ID: posture_008
Revises: posture_007
Create Date: 2027-01-01
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision = "posture_008"
down_revision = "posture_007"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "posture_compliance_records",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("framework", sa.String(300), nullable=False),
        sa.Column("control_id", sa.String(255), nullable=False),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("valid_until", sa.String(10), nullable=True),
        sa.Column("created_by", sa.String(36), nullable=False),
        sa.Column("created_by_name", sa.String(200), nullable=False),
        # microseconds on MySQL too: the history is ordered by it
        sa.Column("created_at", _TS.with_variant(mysql.DATETIME(fsp=6), "mysql"), nullable=True),
        sa.Column("decided_by", sa.String(36), nullable=True),
        sa.Column("decided_by_name", sa.String(200), nullable=True),
        sa.Column("decided_note", sa.Text(), nullable=True),
        sa.Column("decided_at", _TS, nullable=True),
        sa.Column("ended_by_name", sa.String(200), nullable=True),
        sa.Column("ended_at", _TS, nullable=True),
    )
    op.create_index("ix_posture_compliance_records_framework", "posture_compliance_records", ["framework"])
    op.create_table(
        "posture_compliance_snapshots",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("framework", sa.String(300), nullable=False),
        sa.Column("label", sa.String(300), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("items", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(36), nullable=False),
        sa.Column("created_by_name", sa.String(200), nullable=False),
        sa.Column("created_at", _TS, nullable=True),
    )
    op.create_index("ix_posture_compliance_snapshots_framework", "posture_compliance_snapshots", ["framework"])


def downgrade() -> None:
    for t in ("posture_compliance_snapshots", "posture_compliance_records"):
        op.drop_table(t)
