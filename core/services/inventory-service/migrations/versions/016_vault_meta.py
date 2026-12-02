"""Sealed vault: what the built-in vault needs to recognise its own master key.

One row per sealed provider. It holds the key check value and the share counts,
never the key: the master key exists only as recovery shares held by people and,
once unsealed, in inventory-service's memory. Reading this table tells an attacker
that a vault exists and how many shares open it, nothing more.

Additive. A site on the default `env` provider never writes here.

Revision ID: 016
Revises: 015
Create Date: 2026-12-02
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "016"
down_revision = "015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "za_vault_meta" not in tables:
        op.create_table(
            "za_vault_meta",
            sa.Column("provider", sa.String(40), primary_key=True),
            sa.Column("key_check", sa.String(128), nullable=False),
            sa.Column("threshold", sa.Integer, nullable=False),
            sa.Column("shares", sa.Integer, nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )


def downgrade() -> None:
    op.drop_table("za_vault_meta")
