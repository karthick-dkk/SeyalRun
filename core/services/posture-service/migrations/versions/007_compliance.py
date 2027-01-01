"""posture-service 4.3: benchmark results (every rule of an OpenSCAP scan) and the
host groups a compliance framework applies to.

Revision ID: posture_007
Revises: posture_006
Create Date: 2027-01-01
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "posture_007"
down_revision = "posture_006"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "posture_benchmark_contents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("sha256", sa.String(64), nullable=False, unique=True),
        sa.Column("benchmark_id", sa.String(255), nullable=False),
        sa.Column("rules", sa.JSON(), nullable=False),
        sa.Column("created_at", _TS, nullable=True),
    )
    op.create_table(
        "posture_benchmark_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("host_id", sa.String(36), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("content_id", sa.String(36), nullable=False),
        sa.Column("benchmark_id", sa.String(255), nullable=False),
        sa.Column("benchmark_version", sa.String(64), nullable=False),
        sa.Column("profile_id", sa.String(255), nullable=False),
        sa.Column("profile_title", sa.String(300), nullable=False),
        sa.Column("level", sa.Integer(), nullable=True),
        sa.Column("tool", sa.String(128), nullable=False),
        sa.Column("target", sa.String(255), nullable=False),
        sa.Column("evaluated_at", _TS, nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("counts", sa.JSON(), nullable=False),
        sa.Column("results", sa.Text(), nullable=False),
        sa.Column("imported_by", sa.String(36), nullable=False),
        sa.Column("imported_by_name", sa.String(200), nullable=False),
        sa.Column("imported_at", _TS, nullable=True),
        sa.UniqueConstraint("host_id", "sha256", name="uq_posture_benchmark_run_file"),
    )
    op.create_index("ix_posture_benchmark_runs_host", "posture_benchmark_runs", ["host_id", "evaluated_at"])
    op.create_table(
        "posture_compliance_scopes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("framework", sa.String(300), nullable=False),
        sa.Column("group_id", sa.String(36), nullable=False),
        sa.Column("created_by", sa.String(36), nullable=False),
        sa.Column("created_by_name", sa.String(200), nullable=False),
        sa.Column("created_at", _TS, nullable=True),
        sa.UniqueConstraint("framework", "group_id", name="uq_posture_compliance_scope"),
    )


def downgrade() -> None:
    for t in ("posture_compliance_scopes", "posture_benchmark_runs", "posture_benchmark_contents"):
        op.drop_table(t)
