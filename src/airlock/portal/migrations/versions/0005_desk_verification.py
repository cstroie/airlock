"""Desk verification and recovery (M5a): window tickets (method D), account recovery
codes, the recovery step in the requester session.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-03 15:10:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import airlock.shared.db

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("ticket", sa.Column("scope", sa.String(length=8), server_default="visit", nullable=False))
    op.add_column("ticket", sa.Column("valid_until", airlock.shared.db.UTCDateTime(), nullable=True))
    op.add_column("ticket", sa.Column("decision_ref", sa.String(length=200), nullable=True))
    op.add_column("web_session", sa.Column("pending_recovery_id", sa.Uuid(), nullable=True))
    op.create_table(
        "account_recovery",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("basis", sa.String(length=1), nullable=False),
        sa.Column("phone_e164", sa.String(length=16), nullable=False),
        sa.Column("id_document", sa.String(length=16), nullable=True),
        sa.Column("id_last4", sa.String(length=4), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("expires_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("failed_codes", sa.Integer(), nullable=False),
        sa.Column("used_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["created_by"], ["staff.id"], name=op.f("fk_account_recovery_created_by_staff")
        ),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["requester.id"], name=op.f("fk_account_recovery_requester_id_requester")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_account_recovery")),
        sa.UniqueConstraint("code_hash", name=op.f("uq_account_recovery_code_hash")),
    )
    op.create_index(
        op.f("ix_account_recovery_requester_id"), "account_recovery", ["requester_id"], unique=False
    )


def downgrade() -> None:
    op.drop_table("account_recovery")
    with op.batch_alter_table("web_session") as batch:
        batch.drop_column("pending_recovery_id")
    with op.batch_alter_table("ticket") as batch:
        batch.drop_column("decision_ref")
        batch.drop_column("valid_until")
        batch.drop_column("scope")
