"""posture-service 3.0: change requests — policies, CRs, decisions, mailed-link
tokens, activity updates, mails and the hash-chained audit trail. New patch
windows default to IST (Asia/Kolkata); existing windows keep their zone.

Revision ID: posture_006
Revises: posture_005
Create Date: 2026-11-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "posture_006"
down_revision = "posture_005"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)
_BIG = sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "posture_change_policies" not in existing:
        op.create_table(
            "posture_change_policies",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("name", sa.String(200), nullable=False, unique=True),
            sa.Column("activity", sa.String(16), nullable=False),
            sa.Column("group_ids", sa.JSON(), nullable=False),
            sa.Column("required", sa.Boolean(), nullable=False),
            sa.Column("allowed_types", sa.JSON(), nullable=False),
            sa.Column("notice_hours", sa.Integer(), nullable=False),
            sa.Column("expiry_hours", sa.Integer(), nullable=False),
            sa.Column("consult_hours", sa.Integer(), nullable=False),
            sa.Column("raisers", sa.JSON(), nullable=False),
            sa.Column("owners", sa.JSON(), nullable=False),
            sa.Column("consulted", sa.JSON(), nullable=False),
            sa.Column("approver_steps", sa.JSON(), nullable=False),
            sa.Column("notify", sa.JSON(), nullable=False),
            sa.Column("mail_events", sa.JSON(), nullable=False),
            sa.Column("priority", sa.Integer(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("created_at", _TS, nullable=True),
            sa.Column("updated_at", _TS, nullable=True),
        )
    if "posture_change_requests" not in existing:
        op.create_table(
            "posture_change_requests",
            sa.Column("id", _BIG, primary_key=True, autoincrement=True),
            sa.Column("title", sa.String(300), nullable=False),
            sa.Column("activity", sa.String(16), nullable=False),
            sa.Column("change_type", sa.String(16), nullable=False),
            sa.Column("status", sa.String(16), nullable=False),
            sa.Column("status_reason", sa.Text(), nullable=False),
            sa.Column("risk", sa.String(8), nullable=False),
            sa.Column("users_notice", sa.String(16), nullable=False),
            sa.Column("purpose", sa.Text(), nullable=False),
            sa.Column("services", sa.Text(), nullable=False),
            sa.Column("downtime_required", sa.Boolean(), nullable=False),
            sa.Column("downtime", sa.Text(), nullable=False),
            sa.Column("plan", sa.Text(), nullable=False),
            sa.Column("pre_check", sa.Text(), nullable=False),
            sa.Column("post_check", sa.Text(), nullable=False),
            sa.Column("health_check", sa.Text(), nullable=False),
            sa.Column("rollback", sa.Text(), nullable=False),
            sa.Column("window_id", sa.String(36), nullable=True),
            sa.Column("planned_start", _TS, nullable=True),
            sa.Column("planned_end", _TS, nullable=True),
            sa.Column("host_ids", sa.JSON(), nullable=False),
            sa.Column("group_ids", sa.JSON(), nullable=False),
            sa.Column("policy_id", sa.String(36), nullable=True),
            sa.Column("owner_id", sa.String(36), nullable=True),
            sa.Column("owner_name", sa.String(200), nullable=False),
            sa.Column("raised_by", sa.String(36), nullable=False),
            sa.Column("raised_by_name", sa.String(200), nullable=False),
            sa.Column("people", sa.JSON(), nullable=False),
            sa.Column("current_step", sa.Integer(), nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("linked_rollout_id", sa.String(36), nullable=True),
            sa.Column("result", sa.JSON(), nullable=False),
            sa.Column("submitted_at", _TS, nullable=True),
            sa.Column("review_until", _TS, nullable=True),
            sa.Column("approved_at", _TS, nullable=True),
            sa.Column("reminded_at", _TS, nullable=True),
            sa.Column("started_at", _TS, nullable=True),
            sa.Column("finished_at", _TS, nullable=True),
            sa.Column("created_at", _TS, nullable=True),
            sa.Column("updated_at", _TS, nullable=True),
        )
        op.create_index("ix_posture_change_requests_status", "posture_change_requests", ["status"])
    if "posture_change_events" not in existing:
        op.create_table(
            "posture_change_events",
            sa.Column("id", _BIG, primary_key=True, autoincrement=True),
            sa.Column("change_id", sa.BigInteger(), nullable=False),
            sa.Column("at", _TS, nullable=True),
            sa.Column("event", sa.String(48), nullable=False),
            sa.Column("by", sa.String(200), nullable=False),
            sa.Column("detail", sa.Text(), nullable=False),
            sa.Column("data", sa.JSON(), nullable=False),
            sa.Column("prev_hash", sa.String(64), nullable=False),
            sa.Column("hash", sa.String(64), nullable=False),
        )
        op.create_index("ix_posture_change_events", "posture_change_events", ["change_id", "id"])
    if "posture_change_decisions" not in existing:
        op.create_table(
            "posture_change_decisions",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("change_id", sa.BigInteger(), nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("step", sa.Integer(), nullable=False),
            sa.Column("user_id", sa.String(36), nullable=False),
            sa.Column("user_name", sa.String(200), nullable=False),
            sa.Column("decision", sa.String(16), nullable=False),
            sa.Column("note", sa.Text(), nullable=False),
            sa.Column("proposed_start", _TS, nullable=True),
            sa.Column("via", sa.String(8), nullable=False),
            sa.Column("at", _TS, nullable=True),
        )
        op.create_index("ix_posture_change_decisions", "posture_change_decisions", ["change_id"])
    if "posture_change_tokens" not in existing:
        op.create_table(
            "posture_change_tokens",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("change_id", sa.BigInteger(), nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("step", sa.Integer(), nullable=False),
            sa.Column("user_id", sa.String(36), nullable=False),
            sa.Column("action", sa.String(16), nullable=False),
            sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
            sa.Column("expires_at", _TS, nullable=False),
            sa.Column("used_at", _TS, nullable=True),
            sa.Column("created_at", _TS, nullable=True),
        )
        op.create_index("ix_posture_change_tokens_change", "posture_change_tokens", ["change_id"])
    if "posture_change_updates" not in existing:
        op.create_table(
            "posture_change_updates",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("change_id", sa.BigInteger(), nullable=False),
            sa.Column("status", sa.String(8), nullable=False),
            sa.Column("message", sa.Text(), nullable=False),
            sa.Column("by", sa.String(200), nullable=False),
            sa.Column("roles", sa.JSON(), nullable=False),
            sa.Column("recipients", sa.Integer(), nullable=False),
            sa.Column("at", _TS, nullable=True),
        )
        op.create_index("ix_posture_change_updates", "posture_change_updates", ["change_id"])
    if "posture_change_mails" not in existing:
        op.create_table(
            "posture_change_mails",
            sa.Column("id", _BIG, primary_key=True, autoincrement=True),
            sa.Column("change_id", sa.BigInteger(), nullable=False),
            sa.Column("kind", sa.String(32), nullable=False),
            sa.Column("subject", sa.String(400), nullable=False),
            sa.Column("sent", sa.Integer(), nullable=False),
            sa.Column("failed", sa.Integer(), nullable=False),
            sa.Column("detail", sa.Text(), nullable=False),
            sa.Column("at", _TS, nullable=True),
        )
        op.create_index("ix_posture_change_mails", "posture_change_mails", ["change_id"])


def downgrade() -> None:
    for t in ("posture_change_mails", "posture_change_updates", "posture_change_tokens", "posture_change_decisions",
              "posture_change_events", "posture_change_requests", "posture_change_policies"):
        op.drop_table(t)
