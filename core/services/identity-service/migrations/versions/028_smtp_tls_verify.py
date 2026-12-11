"""SMTP STARTTLS verifies the server certificate, with an explicit opt-out.

za_mail_settings.smtp_tls_verify: true (the default, also for every existing row)
checks the certificate chain and host name on STARTTLS. An installation whose mail
relay uses a certificate that cannot be verified turns it off in Mail settings.

Additive, NOT NULL with a server default, so an older service that does not know
the column keeps reading and writing the row.

Revision ID: 028
Revises: 027
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "028"
down_revision = "027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if "smtp_tls_verify" not in {c["name"] for c in insp.get_columns("za_mail_settings")}:
        op.add_column(
            "za_mail_settings",
            sa.Column("smtp_tls_verify", sa.Boolean, nullable=False, server_default=sa.true()),
        )


def downgrade() -> None:
    op.drop_column("za_mail_settings", "smtp_tls_verify")
