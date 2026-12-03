"""Tickets and requester accounts (M3): tickets, SMS codes, notification outbox,
requester verification fields, session state for the requester flows.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-03 11:14:17.784000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import airlock.shared.db

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "notification",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("channel", sa.String(length=8), nullable=False),
        sa.Column("recipient", sa.String(length=254), nullable=False),
        sa.Column("template", sa.String(length=40), nullable=False),
        sa.Column("locale", sa.String(length=2), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=8), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("created_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("send_after", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("expires_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("sent_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("last_error", sa.String(length=200), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification")),
    )
    with op.batch_alter_table("notification", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_notification_created_at"), ["created_at"], unique=False)
        batch_op.create_index(batch_op.f("ix_notification_status"), ["status"], unique=False)

    op.create_table(
        "otp_challenge",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("phone_e164", sa.String(length=16), nullable=True),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("created_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("expires_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("consumed_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_otp_challenge")),
    )
    with op.batch_alter_table("otp_challenge", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_otp_challenge_expires_at"), ["expires_at"], unique=False)

    op.create_table(
        "ticket",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("patient_id", sa.Uuid(), nullable=False),
        sa.Column("desk", sa.String(length=16), nullable=False),
        sa.Column("receiver_name", sa.String(length=200), nullable=False),
        sa.Column("relation", sa.String(length=16), nullable=False),
        sa.Column("id_document", sa.String(length=16), nullable=False),
        sa.Column("id_last4", sa.String(length=4), nullable=False),
        sa.Column("phone_e164", sa.String(length=16), nullable=False),
        sa.Column("locale", sa.String(length=2), nullable=False),
        sa.Column("issued_by", sa.Uuid(), nullable=False),
        sa.Column("issued_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("expires_at", airlock.shared.db.UTCDateTime(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("failed_codes", sa.Integer(), nullable=False),
        sa.Column("redeemed_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.Column("requester_id", sa.Uuid(), nullable=True),
        sa.Column("grant_id", sa.Uuid(), nullable=True),
        sa.Column("revoked_by", sa.Uuid(), nullable=True),
        sa.Column("revoked_at", airlock.shared.db.UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["grant_id"], ["access_grant.id"], name=op.f("fk_ticket_grant_id_access_grant")
        ),
        sa.ForeignKeyConstraint(["issued_by"], ["staff.id"], name=op.f("fk_ticket_issued_by_staff")),
        sa.ForeignKeyConstraint(["patient_id"], ["patient.id"], name=op.f("fk_ticket_patient_id_patient")),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["requester.id"], name=op.f("fk_ticket_requester_id_requester")
        ),
        sa.ForeignKeyConstraint(["revoked_by"], ["staff.id"], name=op.f("fk_ticket_revoked_by_staff")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ticket")),
        sa.UniqueConstraint("code_hash", name=op.f("uq_ticket_code_hash")),
    )
    with op.batch_alter_table("ticket", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_ticket_patient_id"), ["patient_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_ticket_phone_e164"), ["phone_e164"], unique=False)
        batch_op.create_index(batch_op.f("ix_ticket_requester_id"), ["requester_id"], unique=False)

    op.create_table(
        "ticket_accession",
        sa.Column("ticket_id", sa.Uuid(), nullable=False),
        sa.Column("accession", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["ticket.id"],
            name=op.f("fk_ticket_accession_ticket_id_ticket"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", "accession", name=op.f("pk_ticket_accession")),
    )
    with op.batch_alter_table("requester", schema=None) as batch_op:
        batch_op.add_column(sa.Column("phone_verified_at", airlock.shared.db.UTCDateTime(), nullable=True))
        batch_op.add_column(sa.Column("email_verified_at", airlock.shared.db.UTCDateTime(), nullable=True))
        batch_op.add_column(sa.Column("email_verify_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("email_verify_expires", airlock.shared.db.UTCDateTime(), nullable=True))
        batch_op.add_column(sa.Column("last_login_at", airlock.shared.db.UTCDateTime(), nullable=True))
        batch_op.create_unique_constraint(batch_op.f("uq_requester_email_verify_hash"), ["email_verify_hash"])
        batch_op.create_unique_constraint(batch_op.f("uq_requester_phone_e164"), ["phone_e164"])

    with op.batch_alter_table("web_session", schema=None) as batch_op:
        batch_op.add_column(sa.Column("pending_ticket_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("otp_challenge_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("pow_seq", sa.Integer(), nullable=False))


def downgrade() -> None:
    with op.batch_alter_table("web_session", schema=None) as batch_op:
        batch_op.drop_column("pow_seq")
        batch_op.drop_column("otp_challenge_id")
        batch_op.drop_column("pending_ticket_id")

    with op.batch_alter_table("requester", schema=None) as batch_op:
        batch_op.drop_constraint(batch_op.f("uq_requester_phone_e164"), type_="unique")
        batch_op.drop_constraint(batch_op.f("uq_requester_email_verify_hash"), type_="unique")
        batch_op.drop_column("last_login_at")
        batch_op.drop_column("email_verify_expires")
        batch_op.drop_column("email_verify_hash")
        batch_op.drop_column("email_verified_at")
        batch_op.drop_column("phone_verified_at")

    op.drop_table("ticket_accession")
    with op.batch_alter_table("ticket", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_ticket_requester_id"))
        batch_op.drop_index(batch_op.f("ix_ticket_phone_e164"))
        batch_op.drop_index(batch_op.f("ix_ticket_patient_id"))

    op.drop_table("ticket")
    with op.batch_alter_table("otp_challenge", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_otp_challenge_expires_at"))

    op.drop_table("otp_challenge")
    with op.batch_alter_table("notification", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_notification_status"))
        batch_op.drop_index(batch_op.f("ix_notification_created_at"))

    op.drop_table("notification")
