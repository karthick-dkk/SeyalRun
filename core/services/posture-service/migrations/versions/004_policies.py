"""posture-service M5: server policies, immutable versions, group assignments, per-host
check results, apply/fix requests, policy runs and history.

Revision ID: posture_004
Revises: posture_003
Create Date: 2026-11-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "posture_004"
down_revision = "posture_003"
branch_labels = None
depends_on = None

_BIGID = sa.BigInteger().with_variant(sa.Integer(), "sqlite")
_TS = sa.DateTime(timezone=True)
TABLES = ("posture_policy_events", "posture_policy_runs", "posture_policy_requests", "posture_policy_hosts",
          "posture_policy_assignments", "posture_policy_versions", "posture_policies")


def _id() -> sa.Column:
    return sa.Column("id", sa.String(36), primary_key=True)


def _s(name: str, n: int, null: bool = False) -> sa.Column:
    return sa.Column(name, sa.String(n), nullable=null)


def _j(name: str) -> sa.Column:
    return sa.Column(name, sa.JSON(), nullable=False)


def _t(name: str) -> sa.Column:
    return sa.Column(name, sa.Text(), nullable=False)


def _i(name: str, null: bool = False) -> sa.Column:
    return sa.Column(name, sa.Integer(), nullable=null)


def _ts(name: str) -> sa.Column:
    return sa.Column(name, _TS, nullable=True)


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())

    def create(name: str, *cols, indexes: tuple = ()) -> None:
        if name in existing:
            return
        op.create_table(name, *cols)
        for iname, icols in indexes:
            op.create_index(iname, name, list(icols))

    create("posture_policies", _id(), sa.Column("name", sa.String(200), nullable=False, unique=True), _t("description"),
           _s("drift_action", 16), _i("current_version"), _s("created_by", 36), _s("created_by_name", 200),
           _j("editor_ids"), _ts("created_at"), _ts("updated_at"))
    create("posture_policy_versions", _id(), _s("policy_id", 36), _i("version"), _j("content"), _s("content_hash", 64),
           _s("drift_action", 16), _t("note"), _s("created_by", 36), _s("created_by_name", 200), _ts("created_at"),
           sa.UniqueConstraint("policy_id", "version", name="uq_posture_policy_version"))
    create("posture_policy_assignments", _id(), _s("policy_id", 36), _s("group_id", 36), _s("created_by", 36),
           _s("created_by_name", 200), _ts("created_at"),
           sa.UniqueConstraint("policy_id", "group_id", name="uq_posture_policy_assignment"))
    create("posture_policy_hosts", _id(), _s("policy_id", 36), _s("host_id", 36), _s("hostname", 255), _s("status", 16),
           _i("version", True), _s("content_hash", 64), _j("items"), _j("unmanaged"), _t("error"), _ts("checked_at"),
           _ts("applied_at"),
           sa.UniqueConstraint("policy_id", "host_id", name="uq_posture_policy_host"),
           indexes=(("ix_posture_policy_hosts_status", ("status",)),))
    create("posture_policy_requests", _id(), _s("policy_id", 36), _i("version"), _s("content_hash", 64), _s("kind", 16),
           _j("host_ids"), _s("status", 24), _t("reason"), _s("requested_by", 36), _s("requested_by_name", 200),
           _j("accountable_ids"), _s("approved_by", 36, True), _s("approved_by_name", 200), _ts("approved_at"),
           _t("decided_reason"), _ts("created_at"), _ts("finished_at"),
           indexes=(("ix_posture_policy_requests_status", ("status",)),))
    create("posture_policy_runs", _id(), _s("policy_id", 36), _s("host_id", 36), _s("request_id", 36, True),
           _s("kind", 8), _s("trigger", 16), _i("version"), _s("content_hash", 64), _s("status", 20), _ts("not_before"),
           _s("job_run_id", 36, True), _i("tries"), _s("requested_by", 36), _s("requested_by_name", 200), _j("result"),
           _t("error"), _ts("created_at"), _ts("started_at"), _ts("finished_at"),
           indexes=(("ix_posture_policy_runs_status", ("status", "not_before")),
                    ("ix_posture_policy_runs_host", ("policy_id", "host_id", "created_at"))))
    create("posture_policy_events", sa.Column("id", _BIGID, primary_key=True, autoincrement=True),
           _s("policy_id", 36), _s("host_id", 36, True), _ts("at"), _s("event", 64), _s("by", 200), _t("detail"),
           indexes=(("ix_posture_policy_events", ("policy_id", "id")),))


def downgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    for t in TABLES:
        if t in existing:
            op.drop_table(t)
