"""share with the doctor (SPEC D99)

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-06 09:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from airlock.shared.db import UTCDateTime

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("web_session", sa.Column("share_id", sa.Uuid(), nullable=True))
    op.create_table(
        "doctor_share",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("patient_id", sa.Uuid(), nullable=False),
        sa.Column("doctor_email", sa.String(254), nullable=False),
        sa.Column("locale", sa.String(2), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("pin_hash", sa.String(64), nullable=True),
        sa.Column("pin_attempts", sa.Integer(), nullable=False),
        sa.Column("locked_at", UTCDateTime(), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("valid_until", UTCDateTime(), nullable=False),
        sa.Column("opened_at", UTCDateTime(), nullable=True),
        sa.Column("revoked_at", UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["retrieval_request.id"],
            name=op.f("fk_doctor_share_request_id_retrieval_request"),
        ),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["requester.id"], name=op.f("fk_doctor_share_requester_id_requester")
        ),
        sa.ForeignKeyConstraint(
            ["patient_id"], ["patient.id"], name=op.f("fk_doctor_share_patient_id_patient")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_doctor_share")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_doctor_share_token_hash")),
    )
    op.create_index(op.f("ix_doctor_share_request_id"), "doctor_share", ["request_id"])
    op.create_index(op.f("ix_doctor_share_requester_id"), "doctor_share", ["requester_id"])
    op.create_table(
        "doctor_share_study",
        sa.Column("share_id", sa.Uuid(), nullable=False),
        sa.Column("study_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["share_id"],
            ["doctor_share.id"],
            name=op.f("fk_doctor_share_study_share_id_doctor_share"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["study_id"], ["study.id"], name=op.f("fk_doctor_share_study_study_id_study")
        ),
        sa.PrimaryKeyConstraint("share_id", "study_id", name=op.f("pk_doctor_share_study")),
    )
    op.create_table(
        "doctor_share_event",
        sa.Column(
            "id", sa.BigInteger().with_variant(sa.Integer(), "sqlite"), autoincrement=True, nullable=False
        ),
        sa.Column("share_id", sa.Uuid(), nullable=False),
        sa.Column("at", UTCDateTime(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("study_id", sa.Uuid(), nullable=True),
        sa.ForeignKeyConstraint(
            ["share_id"],
            ["doctor_share.id"],
            name=op.f("fk_doctor_share_event_share_id_doctor_share"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["study_id"], ["study.id"], name=op.f("fk_doctor_share_event_study_id_study")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_doctor_share_event")),
    )
    op.create_index(op.f("ix_doctor_share_event_share_id"), "doctor_share_event", ["share_id"])


def downgrade() -> None:
    op.drop_table("doctor_share_event")
    op.drop_table("doctor_share_study")
    op.drop_table("doctor_share")
    with op.batch_alter_table("web_session") as batch:
        batch.drop_column("share_id")
