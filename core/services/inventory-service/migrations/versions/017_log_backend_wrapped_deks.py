"""Log backend secrets under the vault master key.

za_log_backend_config.es_api_key and .s3_secret_access_key were encrypted straight
under the .env key. Each gets a `<field>_dek` column for a wrapped per-field DEK,
so a sealed vault or an external key service protects them like every credential.

Additive and nullable. NULL means "still in the 3.0 single-key format", which is
what a site on the default `env` provider keeps writing, so nothing changes for
it and 3.0 can still read its rows.

Revision ID: 017
Revises: 016
Create Date: 2026-12-02
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "017"
down_revision = "016"
branch_labels = None
depends_on = None

_COLS = ("es_api_key_dek", "s3_secret_access_key_dek")


def upgrade() -> None:
    have = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("za_log_backend_config")}
    for col in _COLS:
        if col not in have:
            op.add_column("za_log_backend_config", sa.Column(col, sa.Text, nullable=True))


def downgrade() -> None:
    for col in _COLS:
        op.drop_column("za_log_backend_config", col)
