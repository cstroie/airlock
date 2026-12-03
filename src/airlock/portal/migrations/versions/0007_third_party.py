"""Third-party release (M5c): the release record beside its retrieval request, and the
opened link in the session.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-03 19:05:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

import airlock.shared.db

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("web_session", sa.Column("release_id", sa.Uuid(), nullable=True))
    op.create_table(
        "third_party_release",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("recipient_kind", sa.String(length=24), nullable=False),
        sa.Column("recipient_institution", sa.String(length=200), nullable=False),
        sa.Column("recipient_person", sa.String(length=200), nullable=True),
        sa.Column("recipient_email", sa.String(length=254), nullable=True),
        sa.Column("recipient_phone", sa.String(length=16), nullable=True),
        sa.Column("legal_basis", sa.String(length=32), nullable=False),
        sa.Column("motivation", sa.Text(), nullable=False),
        sa.Column("document_type", sa.String(length=32), nullable=False),
        sa.Column("document_size", sa.Integer(), nullable=False),
        sa.Column(
            "document_enc",
            sa.LargeBinary().with_variant(mysql.MEDIUMBLOB(), "mysql", "mariadb"),
            nullable=False,
        ),
        sa.Column("delivery", sa.String(length=8), nullable=False),
        sa.Column("confidential", sa.Boolean(), nullable=False),
        sa.Column("needs_approval", sa.Boolean(), nullable=False),
        sa.Column("locale", sa.String(length=2), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("approved_by", sa.Uuid(), nullable=True),
        sa.Column("approved_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("token_hash", sa.String(length=64), nullable=True),
        sa.Column("pin_hash", sa.String(length=64), nullable=True),
        sa.Column("pin_attempts", sa.Integer(), nullable=False),
        sa.Column("locked_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("link_sent_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("opened_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["approved_by"], ["staff.id"], name=op.f("fk_third_party_release_approved_by_staff")
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["staff.id"], name=op.f("fk_third_party_release_created_by_staff")
        ),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["retrieval_request.id"],
            name=op.f("fk_third_party_release_request_id_retrieval_request"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_third_party_release")),
        sa.UniqueConstraint("request_id", name=op.f("uq_third_party_release_request_id")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_third_party_release_token_hash")),
    )


def downgrade() -> None:
    op.drop_table("third_party_release")
    with op.batch_alter_table("web_session") as batch:
        batch.drop_column("release_id")
