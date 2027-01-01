"""Delete the stored Ansible Galaxy API key.

Nothing ever used it, it was stored unencrypted in za_settings['integrations'],
and 4.2.2 no longer accepts or returns it. The rest of the row stays.

Not reversible: the key is gone. Enter a new one where it is used (the Ansible
configuration of the image build).

Revision ID: 029
Revises: 028
Create Date: 2027-01-01
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "029"
down_revision = "028"
branch_labels = None
depends_on = None

_settings = sa.table("za_settings", sa.column("key", sa.String), sa.column("value", sa.JSON))


def upgrade() -> None:
    bind = op.get_bind()
    value = bind.execute(sa.select(_settings.c.value).where(_settings.c.key == "integrations")).scalar()
    config = value.get("config") if isinstance(value, dict) else None
    galaxy = config.get("galaxy") if isinstance(config, dict) else None
    if not isinstance(galaxy, dict) or "api_key" not in galaxy:
        return
    galaxy = {k: v for k, v in galaxy.items() if k != "api_key"}
    bind.execute(_settings.update().where(_settings.c.key == "integrations")
                 .values(value={**value, "config": {**config, "galaxy": galaxy}}))


def downgrade() -> None:
    pass
