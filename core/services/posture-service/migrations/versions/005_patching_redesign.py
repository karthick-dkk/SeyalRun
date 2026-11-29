"""posture-service patching redesign: package proxies, mirror "reached through",
servers per maintenance window, and pre/post-check switches on existing baselines.

Revision ID: posture_005
Revises: posture_004
Create Date: 2026-11-29
"""

from __future__ import annotations

import json

import sqlalchemy as sa
from alembic import op

revision = "posture_005"
down_revision = "posture_004"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def _cols(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "posture_patch_proxies" not in existing:
        op.create_table(
            "posture_patch_proxies",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("name", sa.String(40), nullable=False, unique=True),
            sa.Column("url", sa.String(500), nullable=False),
            sa.Column("families", sa.JSON(), nullable=False),
            sa.Column("no_proxy", sa.JSON(), nullable=False),
            sa.Column("credential_id", sa.String(36), nullable=True),
            sa.Column("mode", sa.String(16), nullable=False),
            sa.Column("group_ids", sa.JSON(), nullable=False),
            sa.Column("tag_selectors", sa.JSON(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("editor_ids", sa.JSON(), nullable=False),
            sa.Column("created_at", _TS, nullable=True),
            sa.Column("updated_at", _TS, nullable=True),
        )
    if "proxy_id" not in _cols("posture_patch_repos"):
        op.add_column("posture_patch_repos", sa.Column("proxy_id", sa.String(36), nullable=True))
    if "group_ids" not in _cols("posture_patch_windows"):
        op.add_column("posture_patch_windows", sa.Column("group_ids", sa.JSON(), nullable=True))
        op.execute(sa.text("UPDATE posture_patch_windows SET group_ids = '[]'"))
        with op.batch_alter_table("posture_patch_windows") as b:
            b.alter_column("group_ids", existing_type=sa.JSON(), nullable=False)

    # Pre/post-checks are off by default for new baselines. A baseline saved before
    # the switches existed ran every check it configured: keep it doing so.
    bind = op.get_bind()
    t = sa.table("posture_patch_baselines", sa.column("id", sa.String), sa.column("config", sa.JSON))
    for bid, cfg in bind.execute(sa.select(t.c.id, t.c.config)).all():
        cfg = json.loads(cfg) if isinstance(cfg, str) else dict(cfg or {})
        if "pre_checks" in cfg and "post_checks" in cfg:
            continue
        cfg.setdefault("pre_checks", True)
        cfg.setdefault("post_checks", True)
        bind.execute(t.update().where(t.c.id == bid).values(config=cfg))


def downgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "group_ids" in _cols("posture_patch_windows"):
        with op.batch_alter_table("posture_patch_windows") as b:
            b.drop_column("group_ids")
    if "proxy_id" in _cols("posture_patch_repos"):
        with op.batch_alter_table("posture_patch_repos") as b:
            b.drop_column("proxy_id")
    if "posture_patch_proxies" in existing:
        op.drop_table("posture_patch_proxies")
