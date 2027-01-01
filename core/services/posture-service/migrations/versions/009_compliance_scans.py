"""posture-service 4.3: benchmark scans that SeyalRun starts itself, and their schedule.

Revision ID: posture_009
Revises: posture_008
Create Date: 2027-01-01
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision = "posture_009"
down_revision = "posture_008"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "posture_compliance_scans",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("host_id", sa.String(36), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("level", sa.Integer(), nullable=False),
        sa.Column("trigger", sa.String(16), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("not_before", _TS, nullable=True),
        sa.Column("tries", sa.Integer(), nullable=False),
        sa.Column("job_run_id", sa.String(36), nullable=True),
        sa.Column("run_id", sa.String(36), nullable=True),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("requested_by", sa.String(36), nullable=False),
        sa.Column("requested_by_name", sa.String(200), nullable=False),
        # microseconds on MySQL too: the list is ordered by it
        sa.Column("created_at", _TS.with_variant(mysql.DATETIME(fsp=6), "mysql"), nullable=True),
        sa.Column("started_at", _TS, nullable=True),
        sa.Column("finished_at", _TS, nullable=True),
    )
    op.create_index("ix_posture_compliance_scans_status", "posture_compliance_scans", ["status", "not_before"])
    op.create_index("ix_posture_compliance_scans_host", "posture_compliance_scans", ["host_id", "created_at"])
    op.create_table(
        "posture_compliance_schedule",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("level", sa.Integer(), nullable=False),
        sa.Column("group_ids", sa.JSON(), nullable=False),
        sa.Column("every_days", sa.Integer(), nullable=False),
        sa.Column("hour", sa.Integer(), nullable=False),
        sa.Column("next_run_at", _TS, nullable=True),
        sa.Column("updated_by", sa.String(36), nullable=False),
        sa.Column("updated_by_name", sa.String(200), nullable=False),
        sa.Column("updated_at", _TS, nullable=True),
    )


def downgrade() -> None:
    op.drop_table("posture_compliance_schedule")
    op.drop_table("posture_compliance_scans")
