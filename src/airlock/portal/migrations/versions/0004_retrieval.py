"""Release and retrieval (M4): retrieval requests with their studies, packs, previews
and report files.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-03 11:32:38.893926
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import airlock.shared.db

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "retrieval_request",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("channel", sa.String(length=16), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=True),
        sa.Column("patient_id", sa.Uuid(), nullable=False),
        sa.Column("wants_preview", sa.Boolean(), nullable=False),
        sa.Column("wants_pack", sa.Boolean(), nullable=False),
        sa.Column("variant", sa.String(length=16), nullable=False),
        sa.Column("with_viewer", sa.Boolean(), nullable=False),
        sa.Column("wants_iso", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("received_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("due_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("extended_until", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("extension_reason", sa.Text(), nullable=True),
        sa.Column("extended_by", sa.Uuid(), nullable=True),
        sa.Column("created_by_staff", sa.Uuid(), nullable=True),
        sa.Column("recipient_name", sa.String(length=200), nullable=True),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        sa.Column("decided_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("ready_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("closed_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("last_error", sa.String(length=200), nullable=True),
        sa.ForeignKeyConstraint(
            ["created_by_staff"], ["staff.id"], name=op.f("fk_retrieval_request_created_by_staff_staff")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["staff.id"], name=op.f("fk_retrieval_request_decided_by_staff")
        ),
        sa.ForeignKeyConstraint(
            ["extended_by"], ["staff.id"], name=op.f("fk_retrieval_request_extended_by_staff")
        ),
        sa.ForeignKeyConstraint(
            ["patient_id"], ["patient.id"], name=op.f("fk_retrieval_request_patient_id_patient")
        ),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["requester.id"], name=op.f("fk_retrieval_request_requester_id_requester")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_retrieval_request")),
    )
    with op.batch_alter_table("retrieval_request", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_retrieval_request_due_at"), ["due_at"], unique=False)
        batch_op.create_index(batch_op.f("ix_retrieval_request_patient_id"), ["patient_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_retrieval_request_requester_id"), ["requester_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_retrieval_request_status"), ["status"], unique=False)

    op.create_table(
        "pack",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("file_name", sa.String(length=80), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("ready_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("expires_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("downloads", sa.Integer(), nullable=False),
        sa.Column("max_downloads", sa.Integer(), nullable=False),
        sa.Column("deleted_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["request_id"], ["retrieval_request.id"], name=op.f("fk_pack_request_id_retrieval_request")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_pack")),
        sa.UniqueConstraint("request_id", "kind", name=op.f("uq_pack_request_id_kind")),
    )
    with op.batch_alter_table("pack", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_pack_expires_at"), ["expires_at"], unique=False)
        batch_op.create_index(batch_op.f("ix_pack_request_id"), ["request_id"], unique=False)

    op.create_table(
        "preview",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("study_id", sa.Uuid(), nullable=False),
        sa.Column("series", sa.JSON(), nullable=False),
        sa.Column("ready_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("expires_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("deleted_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["request_id"], ["retrieval_request.id"], name=op.f("fk_preview_request_id_retrieval_request")
        ),
        sa.ForeignKeyConstraint(["study_id"], ["study.id"], name=op.f("fk_preview_study_id_study")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_preview")),
        sa.UniqueConstraint("request_id", "study_id", name=op.f("uq_preview_request_id_study_id")),
    )
    with op.batch_alter_table("preview", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_preview_expires_at"), ["expires_at"], unique=False)
        batch_op.create_index(batch_op.f("ix_preview_request_id"), ["request_id"], unique=False)

    op.create_table(
        "report_file",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("study_id", sa.Uuid(), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("file_name", sa.String(length=80), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("attached_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(["attached_by"], ["staff.id"], name=op.f("fk_report_file_attached_by_staff")),
        sa.ForeignKeyConstraint(["study_id"], ["study.id"], name=op.f("fk_report_file_study_id_study")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_report_file")),
        sa.UniqueConstraint("study_id", name=op.f("uq_report_file_study_id")),
    )
    op.create_table(
        "request_study",
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("study_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["retrieval_request.id"],
            name=op.f("fk_request_study_request_id_retrieval_request"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["study_id"], ["study.id"], name=op.f("fk_request_study_study_id_study")),
        sa.PrimaryKeyConstraint("request_id", "study_id", name=op.f("pk_request_study")),
    )


def downgrade() -> None:
    # Tables only (see 0003): MariaDB refuses to drop an index that backs a foreign key.
    op.drop_table("request_study")
    op.drop_table("report_file")
    op.drop_table("preview")
    op.drop_table("pack")
    op.drop_table("retrieval_request")
