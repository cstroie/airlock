"""Bridge channel (M2): nonce table for signed requests; withdrawal reason on studies.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-03 10:04:06.633141
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import airlock.shared.db

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "bridge_nonce",
        sa.Column("nonce", sa.String(length=32), nullable=False),
        sa.Column("seen_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.PrimaryKeyConstraint("nonce", name=op.f("pk_bridge_nonce")),
    )
    with op.batch_alter_table("bridge_nonce", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_bridge_nonce_seen_at"), ["seen_at"], unique=False)

    with op.batch_alter_table("study", schema=None) as batch_op:
        batch_op.add_column(sa.Column("withdraw_reason", sa.String(length=16), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("study", schema=None) as batch_op:
        batch_op.drop_column("withdraw_reason")

    with op.batch_alter_table("bridge_nonce", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_bridge_nonce_seen_at"))

    op.drop_table("bridge_nonce")
