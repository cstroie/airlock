"""settings in the database and the staff interface language (SPEC D98)

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-05 09:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from airlock.shared.db import UTCDateTime

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "setting",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("updated_by", sa.String(64), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
    )
    op.add_column("staff", sa.Column("locale", sa.String(2), nullable=False, server_default="ro"))


def downgrade() -> None:
    op.drop_column("staff", "locale")
    op.drop_table("setting")
