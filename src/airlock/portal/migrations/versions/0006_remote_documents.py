"""Remote identity documents (M5b): submissions checked by a verifier, sealed documents,
the confirmed phone of a registration in progress.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-03 17:20:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

import airlock.shared.db

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("web_session", sa.Column("pending_phone", sa.String(length=16), nullable=True))
    op.create_table(
        "identity_submission",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("relation", sa.String(length=16), nullable=True),
        sa.Column("patient_key", sa.String(length=64), nullable=True),
        sa.Column("patient_name", sa.String(length=200), nullable=True),
        sa.Column("patient_birth_date", sa.Date(), nullable=True),
        sa.Column("decision_ref", sa.String(length=200), nullable=True),
        sa.Column("decision_until", sa.Date(), nullable=True),
        sa.Column("sender_name", sa.String(length=200), nullable=False),
        sa.Column("old_phone", sa.String(length=16), nullable=True),
        sa.Column("new_phone", sa.String(length=16), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("locale", sa.String(length=2), nullable=False),
        sa.Column("submitted_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        sa.Column("decided_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("patient_id", sa.Uuid(), nullable=True),
        sa.Column("grant_id", sa.Uuid(), nullable=True),
        sa.Column("documents_deleted_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["staff.id"], name=op.f("fk_identity_submission_decided_by_staff")
        ),
        sa.ForeignKeyConstraint(
            ["grant_id"], ["access_grant.id"], name=op.f("fk_identity_submission_grant_id_access_grant")
        ),
        sa.ForeignKeyConstraint(
            ["patient_id"], ["patient.id"], name=op.f("fk_identity_submission_patient_id_patient")
        ),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["requester.id"], name=op.f("fk_identity_submission_requester_id_requester")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_identity_submission")),
    )
    op.create_index(
        op.f("ix_identity_submission_requester_id"), "identity_submission", ["requester_id"], unique=False
    )
    op.create_index(op.f("ix_identity_submission_status"), "identity_submission", ["status"], unique=False)
    op.create_table(
        "identity_document",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("submission_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=24), nullable=False),
        sa.Column("content_type", sa.String(length=32), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column(
            "sealed", sa.LargeBinary().with_variant(mysql.MEDIUMBLOB(), "mysql", "mariadb"), nullable=False
        ),
        sa.Column("created_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["submission_id"],
            ["identity_submission.id"],
            name=op.f("fk_identity_document_submission_id_identity_submission"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_identity_document")),
    )
    op.create_index(
        op.f("ix_identity_document_submission_id"), "identity_document", ["submission_id"], unique=False
    )


def downgrade() -> None:
    op.drop_table("identity_document")
    op.drop_table("identity_submission")
    with op.batch_alter_table("web_session") as batch:
        batch.drop_column("pending_phone")
