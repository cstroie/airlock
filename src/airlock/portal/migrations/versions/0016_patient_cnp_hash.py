"""patient identity by CNP hash; every Hipocrate id of a patient

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-04 15:30:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("patient", sa.Column("cnp_hash", sa.String(length=64), nullable=True))
    op.create_index("ix_patient_cnp_hash", "patient", ["cnp_hash"], unique=True)
    op.add_column("study", sa.Column("source_key", sa.String(length=64), nullable=True))
    op.create_table(
        "patient_key",
        sa.Column("hospital_key", sa.String(length=64), nullable=False),
        sa.Column("patient_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["patient_id"], ["patient.id"]),
        sa.PrimaryKeyConstraint("hospital_key"),
    )
    op.create_index("ix_patient_key_patient_id", "patient_key", ["patient_id"])
    op.execute("INSERT INTO patient_key (hospital_key, patient_id) SELECT hospital_key, id FROM patient")


def downgrade() -> None:
    op.drop_index("ix_patient_key_patient_id", table_name="patient_key")
    op.drop_table("patient_key")
    op.drop_column("study", "source_key")
    op.drop_index("ix_patient_cnp_hash", table_name="patient")
    op.drop_column("patient", "cnp_hash")
