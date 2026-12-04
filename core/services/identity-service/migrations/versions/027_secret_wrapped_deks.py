"""MFA seeds and mail credentials under the vault master key.

za_users.totp_secret, za_mail_settings.smtp_password and .graph_client_secret
were encrypted straight under the .env key. Each gets a `<field>_dek` column for
a wrapped per-field DEK, so the sealed vault (or an external key service)
protects them like every stored credential.

Additive and nullable. NULL means "still in the 3.0 single-key format", which is
what a site on the default `env` provider keeps writing, so nothing changes for
it and 3.0 can still read its rows.

Revision ID: 027
Revises: 026
Create Date: 2026-12-02
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "027"
down_revision = "026"
branch_labels = None
depends_on = None

_COLS = (
    ("za_users", "totp_secret_dek"),
    ("za_mail_settings", "smtp_password_dek"),
    ("za_mail_settings", "graph_client_secret_dek"),
)


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    for table, col in _COLS:
        if col not in {c["name"] for c in insp.get_columns(table)}:
            op.add_column(table, sa.Column(col, sa.Text, nullable=True))


def downgrade() -> None:
    for table, col in _COLS:
        op.drop_column(table, col)
