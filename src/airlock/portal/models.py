"""Portal data model, M1 part (ARCHITECTURE § 5). Later milestones add their tables.

Conventions: UUIDv7 keys, UTC timestamps (:class:`UTCDateTime`), local calendar dates as
``Date``; no vendor types; no arrays (join tables instead, ADR 0017). ``grant`` is a
reserved word in MariaDB, hence ``access_grant``.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    event,
    insert,
)
from sqlalchemy.dialects import mysql
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Mapped, mapped_column, relationship

from airlock.shared.db import Base, UTCDateTime, utcnow
from airlock.shared.ids import uuid7
from airlock.shared.jobs import Job  # noqa: F401  (same metadata, same migrations)

# SQLite autoincrements only INTEGER PRIMARY KEY; MariaDB gets BIGINT.
BigId = BigInteger().with_variant(Integer, "sqlite")


def _id() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, primary_key=True, default=uuid7)


# -- staff -----------------------------------------------------------------------------


# Small encrypted values: VARBINARY on MariaDB (LargeBinary(n) would become TINYBLOB), BLOB elsewhere.
SECRET_BYTES = LargeBinary().with_variant(mysql.VARBINARY(255), "mysql", "mariadb")


class Role(StrEnum):
    """Back-office roles (SPEC § 3.2)."""

    FRONT_DESK = "front_desk"
    VERIFIER = "verifier"
    RADIOLOGY = "radiology"
    RELEASE_OFFICER = "release_officer"
    HEAD = "head"
    PROVIDER_ADMIN = "provider_admin"
    AUDITOR = "auditor"
    ADMIN = "admin"


class Staff(Base):
    __tablename__ = "staff"

    id: Mapped[uuid.UUID] = _id()
    username: Mapped[str] = mapped_column(String(64), unique=True)
    display_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret_enc: Mapped[bytes | None] = mapped_column(SECRET_BYTES)  # nonce + AES-GCM(secret)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)  # replay protection
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    roles_reviewed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)  # every 6 months
    locale: Mapped[str] = mapped_column(String(2), default="ro")  # interface language, set on My account

    roles: Mapped[list[StaffRole]] = relationship(
        back_populates="staff", cascade="all, delete-orphan", lazy="selectin"
    )

    @property
    def role_set(self) -> frozenset[Role]:
        return frozenset(Role(r.role) for r in self.roles)


class StaffRole(Base):
    __tablename__ = "staff_role"

    staff_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(String(32), primary_key=True)
    granted_by: Mapped[str] = mapped_column(String(64))
    granted_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    staff: Mapped[Staff] = relationship(back_populates="roles")


# -- requesters, patients, studies -----------------------------------------------------


class Requester(Base):
    """Patient, parent, guardian or institutional representative with an account."""

    __tablename__ = "requester"

    id: Mapped[uuid.UUID] = _id()
    display_name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str | None] = mapped_column(String(254))
    # Login name and SMS second factor. Unique: one phone, one account (SPEC § 4.2).
    phone_e164: Mapped[str | None] = mapped_column(String(16), unique=True)
    password_hash: Mapped[str | None] = mapped_column(String(255))
    # Optional app second factor instead of the SMS code (D49), sealed with the upload key.
    totp_secret_enc: Mapped[bytes | None] = mapped_column(SECRET_BYTES)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    locale: Mapped[str] = mapped_column(String(2), default="ro")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    phone_verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # Notifications go only to verified addresses (SECURITY § 3.3).
    email_verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    email_verify_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    email_verify_expires: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class Patient(Base):
    """Stub published by the bridge. No CNP on the portal (ARCHITECTURE § 5): the person is
    identified by ``cnp_hash``, an HMAC of the CNP made on the bridge; ``hospital_key`` is the
    first Hipocrate id seen, and ``PatientKey`` lists every one."""

    __tablename__ = "patient"

    id: Mapped[uuid.UUID] = _id()
    hospital_key: Mapped[str] = mapped_column(String(64), unique=True)
    cnp_hash: Mapped[str | None] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(200))
    birth_date: Mapped[date] = mapped_column(Date)
    sex: Mapped[str | None] = mapped_column(String(1))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class PatientKey(Base):
    """A Hipocrate patient id known for a patient (several when the HIS registered the same
    person twice: the CNP is what ties them)."""

    __tablename__ = "patient_key"

    hospital_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    patient_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("patient.id"), index=True)


@event.listens_for(Patient, "after_insert")
def _first_patient_key(_mapper: object, connection: Connection, target: Patient) -> None:
    """Every patient is reachable by the Hipocrate id they were created with."""
    connection.execute(insert(PatientKey).values(hospital_key=target.hospital_key, patient_id=target.id))


class ReportStatus(StrEnum):
    NONE = "none"
    PRELIMINARY = "preliminary"
    FINAL = "final"


class Study(Base):
    __tablename__ = "study"

    id: Mapped[uuid.UUID] = _id()
    patient_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("patient.id"), index=True)
    study_uid: Mapped[str] = mapped_column(String(64), unique=True)
    accession: Mapped[str | None] = mapped_column(String(64), index=True)
    study_date: Mapped[date] = mapped_column(Date)
    modality: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(String(200), default="")
    complete: Mapped[bool] = mapped_column(Boolean, default=False)
    report_status: Mapped[str] = mapped_column(String(16), default=ReportStatus.NONE)
    report_source: Mapped[str | None] = mapped_column(String(16))  # radiology | orthopedic
    # The Hipocrate id whose request this study was matched to (None: the patient's first id).
    source_key: Mapped[str | None] = mapped_column(String(64))
    withdrawn_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    withdraw_reason: Mapped[str | None] = mapped_column(String(16))  # missing | moved | merged | corrected
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class BridgeNonce(Base):
    """Nonces of signed bridge requests, kept past the timestamp window (replay guard)."""

    __tablename__ = "bridge_nonce"

    nonce: Mapped[str] = mapped_column(String(32), primary_key=True)
    seen_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)


# -- grants and restrictions (SPEC § 4.3) -------------------------------------------------


class Relation(StrEnum):
    SELF = "self"
    PARENT = "parent"
    GUARDIAN = "guardian"
    INSTITUTION = "institution"


class Basis(StrEnum):
    """Assurance method (SPEC § 4.1)."""

    TICKET = "T"
    EID = "E"
    DESK = "D"
    REMOTE = "R"


class GrantScope(StrEnum):
    VISIT = "visit"
    WINDOW = "window"


class GrantStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class AccessGrant(Base):
    __tablename__ = "access_grant"

    id: Mapped[uuid.UUID] = _id()
    requester_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("requester.id"), index=True)
    patient_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("patient.id"), index=True)
    relation: Mapped[str] = mapped_column(String(16))
    basis: Mapped[str] = mapped_column(String(1))
    scope: Mapped[str] = mapped_column(String(8))
    valid_from: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    valid_until: Mapped[datetime | None] = mapped_column(UTCDateTime)  # decision end; age limits apply anyway
    status: Mapped[str] = mapped_column(String(16), default=GrantStatus.ACTIVE)
    suspended_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("restriction.id"))
    created_by_staff: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    revoke_reason: Mapped[str | None] = mapped_column(String(200))

    accessions: Mapped[list[GrantAccession]] = relationship(cascade="all, delete-orphan", lazy="selectin")

    @property
    def accession_set(self) -> frozenset[str]:
        return frozenset(a.accession for a in self.accessions)


class GrantAccession(Base):
    """Studies of a visit-scoped grant (ticket)."""

    __tablename__ = "grant_accession"

    grant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("access_grant.id", ondelete="CASCADE"), primary_key=True
    )
    accession: Mapped[str] = mapped_column(String(64), primary_key=True)


class Restriction(Base):
    """A person barred from a patient's records (court order, protection order …).

    Placed by ``front_desk``; lifted only with dual control: requested by ``front_desk``,
    approved by a different ``head`` (SPEC § 4.3).
    """

    __tablename__ = "restriction"

    id: Mapped[uuid.UUID] = _id()
    patient_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("patient.id"), index=True)
    requester_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requester.id"), index=True)
    person_name: Mapped[str] = mapped_column(String(200))
    person_relation: Mapped[str] = mapped_column(String(40))
    reason: Mapped[str] = mapped_column(Text)
    document_ref: Mapped[str] = mapped_column(String(200))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    lift_requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    lift_requested_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    lift_reason: Mapped[str | None] = mapped_column(Text)
    lifted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    lifted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    @property
    def active(self) -> bool:
        return self.lifted_at is None


# -- tickets (SPEC § 4.1, method T) -------------------------------------------------------


class TicketStatus(StrEnum):
    ISSUED = "issued"
    REDEEMED = "redeemed"
    LOCKED = "locked"  # too many wrong SMS codes: the desk re-issues
    REVOKED = "revoked"


class Ticket(Base):
    """Printed at the desk for one visit. Only a keyed hash of the code is stored."""

    __tablename__ = "ticket"

    id: Mapped[uuid.UUID] = _id()
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    patient_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("patient.id"), index=True)
    desk: Mapped[str] = mapped_column(String(16))  # radiology | orthopedics
    receiver_name: Mapped[str] = mapped_column(String(200))
    relation: Mapped[str] = mapped_column(String(16))
    id_document: Mapped[str] = mapped_column(String(16))  # id_card | passport | residence
    id_last4: Mapped[str] = mapped_column(String(4))
    phone_e164: Mapped[str] = mapped_column(String(16), index=True)
    locale: Mapped[str] = mapped_column(String(2), default="ro")
    issued_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    status: Mapped[str] = mapped_column(String(16), default=TicketStatus.ISSUED)
    # visit: method T, the named studies. window: method D, identity and relationship
    # checked in person, full window until valid_until (end of a guardianship or placement
    # decision; age limits apply anyway).
    scope: Mapped[str] = mapped_column(String(8), default="visit", server_default="visit")
    valid_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    decision_ref: Mapped[str | None] = mapped_column(String(200))
    failed_codes: Mapped[int] = mapped_column(Integer, default=0)
    redeemed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    requester_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requester.id"), index=True)
    grant_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("access_grant.id"))
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    accessions: Mapped[list[TicketAccession]] = relationship(cascade="all, delete-orphan", lazy="selectin")

    @property
    def accession_list(self) -> list[str]:
        return sorted(a.accession for a in self.accessions)


class TicketAccession(Base):
    __tablename__ = "ticket_accession"

    ticket_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ticket.id", ondelete="CASCADE"), primary_key=True
    )
    accession: Mapped[str] = mapped_column(String(64), primary_key=True)


class RecoveryStatus(StrEnum):
    ISSUED = "issued"
    USED = "used"
    LOCKED = "locked"
    REVOKED = "revoked"


class AccountRecovery(Base):
    """A desk-issued code that restores an account (SPEC § 4.2: recovery only through D,
    R or E): the holder confirms the phone checked in person and sets a new password."""

    __tablename__ = "account_recovery"

    id: Mapped[uuid.UUID] = _id()
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    requester_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("requester.id"), index=True)
    basis: Mapped[str] = mapped_column(String(1))  # D (desk) | R (remote documents)
    phone_e164: Mapped[str] = mapped_column(String(16))  # the phone to use from now on
    id_document: Mapped[str | None] = mapped_column(String(16))
    id_last4: Mapped[str | None] = mapped_column(String(4))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    status: Mapped[str] = mapped_column(String(16), default=RecoveryStatus.ISSUED)
    failed_codes: Mapped[int] = mapped_column(Integer, default=0)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


# -- remote identity documents (SPEC § 4.1, method R) ------------------------------------


class SubmissionKind(StrEnum):
    ACCESS = "access"  # full access for a patient
    RECOVERY = "recovery"  # lost phone: a new phone for the account


class SubmissionStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"


class IdentitySubmission(Base):
    """Documents sent from home and checked by a ``verifier``. The documents themselves are
    deleted as soon as the decision is taken; this record and the audit entries stay."""

    __tablename__ = "identity_submission"

    id: Mapped[uuid.UUID] = _id()
    kind: Mapped[str] = mapped_column(String(16))
    requester_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requester.id"), index=True)
    status: Mapped[str] = mapped_column(String(16), default=SubmissionStatus.PENDING, index=True)
    # access: the patient as the sender names them; matched by the verifier
    relation: Mapped[str | None] = mapped_column(String(16))
    patient_key: Mapped[str | None] = mapped_column(String(64))
    patient_name: Mapped[str | None] = mapped_column(String(200))
    patient_birth_date: Mapped[date | None] = mapped_column(Date)
    decision_ref: Mapped[str | None] = mapped_column(String(200))
    decision_until: Mapped[date | None] = mapped_column(Date)
    # recovery: the sender's name, the account's old phone and the new phone (SMS-checked)
    sender_name: Mapped[str] = mapped_column(String(200))
    old_phone: Mapped[str | None] = mapped_column(String(16))
    new_phone: Mapped[str | None] = mapped_column(String(16))
    note: Mapped[str | None] = mapped_column(Text)
    locale: Mapped[str] = mapped_column(String(2), default="ro")
    submitted_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    decision_note: Mapped[str | None] = mapped_column(Text)
    patient_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("patient.id"))
    grant_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("access_grant.id"))
    documents_deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    documents: Mapped[list[IdentityDocument]] = relationship(
        cascade="all, delete-orphan", lazy="select", order_by="IdentityDocument.created_at"
    )


DOCUMENT_BYTES = LargeBinary().with_variant(mysql.MEDIUMBLOB(), "mysql", "mariadb")


class IdentityDocument(Base):
    """One uploaded file, sealed to the verifiers' key (crypto.seal_document)."""

    __tablename__ = "identity_document"

    id: Mapped[uuid.UUID] = _id()
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("identity_submission.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(String(24))  # id_card | birth_certificate | decision | other
    content_type: Mapped[str] = mapped_column(String(32))
    size: Mapped[int] = mapped_column(Integer)
    # Deferred: the public process may not read it back (column grants, accounts.sql).
    sealed: Mapped[bytes] = mapped_column(DOCUMENT_BYTES, deferred=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class OtpChallenge(Base):
    """A one-time SMS code (ticket redemption or login). Only its hash is stored."""

    __tablename__ = "otp_challenge"

    id: Mapped[uuid.UUID] = _id()
    purpose: Mapped[str] = mapped_column(String(16))  # ticket | login | recover
    phone_e164: Mapped[str | None] = mapped_column(String(16))  # None: decoy for unknown accounts
    code_hash: Mapped[str] = mapped_column(String(64))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


# -- notifications (SPEC § 12) ----------------------------------------------------------


class NotificationStatus(StrEnum):
    QUEUED = "queued"
    SENT = "sent"
    FAILED = "failed"


class Notification(Base):
    """Outbox. A separate sender process delivers; parameters are wiped once sent."""

    __tablename__ = "notification"

    id: Mapped[uuid.UUID] = _id()
    channel: Mapped[str] = mapped_column(String(8))  # sms | email
    recipient: Mapped[str] = mapped_column(String(254))
    template: Mapped[str] = mapped_column(String(40))
    locale: Mapped[str] = mapped_column(String(2))
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(8), default=NotificationStatus.QUEUED, index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    send_after: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime)  # an OTP is useless later
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str | None] = mapped_column(String(200))


class StagingMessage(Base):
    """Staging only (M11c): what the sender would have sent to a synthetic number
    (``+40 700 000 …``), shown on the staff site's staging outbox. Kept 24 hours."""

    __tablename__ = "staging_message"

    id: Mapped[uuid.UUID] = _id()
    channel: Mapped[str] = mapped_column(String(8))
    recipient: Mapped[str] = mapped_column(String(254))
    body: Mapped[str] = mapped_column(String(1000))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)


# -- release rules (SPEC § 5) -----------------------------------------------------------


class StudyHold(Base):
    __tablename__ = "study_hold"

    id: Mapped[uuid.UUID] = _id()
    study_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("study.id"), index=True)
    reason: Mapped[str] = mapped_column(Text)
    placed_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    placed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    lifted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    lifted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class ReleaseException(Base):
    """Release before the report (SPEC § 5.2): per study, categorised and motivated."""

    __tablename__ = "release_exception"

    id: Mapped[uuid.UUID] = _id()
    study_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("study.id"), index=True)
    reason_category: Mapped[str] = mapped_column(String(40))
    motivation: Mapped[str] = mapped_column(Text)
    document_ref: Mapped[str | None] = mapped_column(String(200))
    decided_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    decided_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class ReportFile(Base):
    """The report delivered with a study (SPEC § 5.1): radiology PDF fetched by the bridge
    from HippoBridge, or an orthopedic report attached by staff (interim)."""

    __tablename__ = "report_file"

    id: Mapped[uuid.UUID] = _id()
    study_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("study.id"), unique=True)
    source: Mapped[str] = mapped_column(String(16))  # radiology | orthopedic
    file_name: Mapped[str] = mapped_column(String(80))  # under files/reports/
    size: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    attached_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


# -- requests and deliveries (SPEC § 6 to § 8) -------------------------------------------------


class RequestChannel(StrEnum):
    ONLINE = "online"
    DESK = "desk"
    THIRD_PARTY = "third_party"


class RequestStatus(StrEnum):
    PENDING = "pending"  # awaiting radiology approval (outside the window)
    APPROVED = "approved"  # jobs queued; the bridge is building
    READY = "ready"
    FAILED = "failed"
    REJECTED = "rejected"
    DELIVERED = "delivered"  # desk media handed over
    EXPIRED = "expired"
    CANCELLED = "cancelled"


OPEN_REQUEST = (RequestStatus.PENDING, RequestStatus.APPROVED)


class Variant(StrEnum):
    ORIGINAL = "original"
    J2K = "j2k"  # JPEG 2000 lossless; never lossy (SPEC § 7.1)


class RetrievalRequest(Base):
    """A request for preview and/or pack, with its legal deadline (SPEC § 8)."""

    __tablename__ = "retrieval_request"

    id: Mapped[uuid.UUID] = _id()
    channel: Mapped[str] = mapped_column(String(16))
    requester_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requester.id"), index=True)
    patient_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("patient.id"), index=True)
    wants_preview: Mapped[bool] = mapped_column(Boolean, default=False)
    wants_pack: Mapped[bool] = mapped_column(Boolean, default=True)
    variant: Mapped[str] = mapped_column(String(16), default=Variant.ORIGINAL)
    with_viewer: Mapped[bool] = mapped_column(Boolean, default=False)
    wants_iso: Mapped[bool] = mapped_column(Boolean, default=False)  # desk media
    status: Mapped[str] = mapped_column(String(16), default=RequestStatus.APPROVED, index=True)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    due_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    extended_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    extension_reason: Mapped[str | None] = mapped_column(Text)
    extended_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    created_by_staff: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    recipient_name: Mapped[str | None] = mapped_column(String(200))  # desk: who collects the media
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    decision_note: Mapped[str | None] = mapped_column(Text)
    ready_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str | None] = mapped_column(String(200))

    studies: Mapped[list[RequestStudy]] = relationship(cascade="all, delete-orphan", lazy="selectin")

    @property
    def number(self) -> str:
        """Short reference for screens, phone calls and the pack name."""
        return self.id.hex[-8:].upper()

    @property
    def study_ids(self) -> frozenset[uuid.UUID]:
        return frozenset(s.study_id for s in self.studies)

    @property
    def deadline(self) -> datetime:
        return self.extended_until or self.due_at


class ThirdPartyRelease(Base):
    """SPEC § 9: a staff-initiated release to an outside party, carried by a retrieval
    request (channel third_party) so that building, deadlines and expiry are shared.
    Delivery by a one-time link (email) with a PIN by another channel, or desk media."""

    __tablename__ = "third_party_release"

    id: Mapped[uuid.UUID] = _id()
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("retrieval_request.id"), unique=True)
    recipient_kind: Mapped[str] = mapped_column(String(24))  # hospital | doctor | court | police | …
    recipient_institution: Mapped[str] = mapped_column(String(200))
    recipient_person: Mapped[str | None] = mapped_column(String(200))
    recipient_email: Mapped[str | None] = mapped_column(String(254))
    recipient_phone: Mapped[str | None] = mapped_column(String(16))
    legal_basis: Mapped[str] = mapped_column(String(32))
    motivation: Mapped[str] = mapped_column(Text)
    document_type: Mapped[str] = mapped_column(String(32))
    document_size: Mapped[int] = mapped_column(Integer)
    # Staff-only: AES-GCM with AIRLOCK_DATA_KEY. Deferred: listing never reads it.
    document_enc: Mapped[bytes] = mapped_column(DOCUMENT_BYTES, deferred=True)
    delivery: Mapped[str] = mapped_column(String(8))  # link | cd | usb
    confidential: Mapped[bool] = mapped_column(Boolean, default=False)  # hidden from the patient's history
    needs_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    locale: Mapped[str] = mapped_column(String(2), default="ro")
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    pin_hash: Mapped[str | None] = mapped_column(String(64))
    pin_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    link_sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    opened_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class DoctorShare(Base):
    """SPEC D99: a parent shares the result of a ready request with a doctor, who needs no
    account. The link goes to the doctor by email, the PIN is shown to the parent. The share
    never outlives the parent's own access: it is decided again at every file request."""

    __tablename__ = "doctor_share"

    id: Mapped[uuid.UUID] = _id()
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("retrieval_request.id"), index=True)
    requester_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("requester.id"), index=True)
    patient_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("patient.id"))
    doctor_email: Mapped[str] = mapped_column(String(254))
    locale: Mapped[str] = mapped_column(String(2), default="ro")
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    pin_hash: Mapped[str | None] = mapped_column(String(64))
    pin_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    valid_until: Mapped[datetime] = mapped_column(UTCDateTime)
    opened_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    studies: Mapped[list[DoctorShareStudy]] = relationship(
        cascade="all, delete-orphan", lazy="selectin", order_by="DoctorShareStudy.study_id"
    )

    @property
    def study_ids(self) -> frozenset[uuid.UUID]:
        return frozenset(s.study_id for s in self.studies)


class DoctorShareStudy(Base):
    __tablename__ = "doctor_share_study"

    share_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("doctor_share.id", ondelete="CASCADE"), primary_key=True
    )
    study_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("study.id"), primary_key=True)


class DoctorShareEvent(Base):
    """What the doctor opened and when, shown to the parent. No address, no browser data."""

    __tablename__ = "doctor_share_event"

    id: Mapped[int] = mapped_column(BigId, primary_key=True, autoincrement=True)
    share_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("doctor_share.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    kind: Mapped[str] = mapped_column(String(16))  # open | preview | report | pack
    study_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("study.id"))


class RequestStudy(Base):
    __tablename__ = "request_study"

    request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("retrieval_request.id", ondelete="CASCADE"), primary_key=True
    )
    study_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("study.id"), primary_key=True)


class Pack(Base):
    """A built pack (zip) or desk ISO, stored under files/packs/ and sent by nginx."""

    __tablename__ = "pack"

    id: Mapped[uuid.UUID] = _id()
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("retrieval_request.id"), index=True)
    kind: Mapped[str] = mapped_column(String(8), default="zip")  # zip | iso
    file_name: Mapped[str] = mapped_column(String(80))
    size: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    ready_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    downloads: Mapped[int] = mapped_column(Integer, default=0)
    max_downloads: Mapped[int] = mapped_column(Integer, default=3)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    __table_args__ = (UniqueConstraint("request_id", "kind"),)


class Preview(Base):
    """Rendered frames of one study for one request: files/previews/<id>/<series>/<frame>.webp"""

    __tablename__ = "preview"

    id: Mapped[uuid.UUID] = _id()
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("retrieval_request.id"), index=True)
    study_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("study.id"))
    series: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)  # label, frames, width, height
    ready_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    __table_args__ = (UniqueConstraint("request_id", "study_id"),)


# -- audit (append-only, hash-chained) ------------------------------------------------------


class UploadChannel(StrEnum):
    PATIENT = "patient"  # account holder for a patient they hold a grant on: always reviewed
    LINK = "link"  # one-time provider link created by staff
    PROVIDER = "provider"  # provider account (M7)
    DESK = "desk"  # front-desk CD ingest


class UploadStatus(StrEnum):
    OPEN = "open"  # files arriving
    SUBMITTED = "submitted"  # complete; waiting for the scanner
    SCANNED = "scanned"  # clean; upload.import queued for the bridge
    REJECTED = "rejected"  # malware, archive limits, unreadable — files deleted
    REVIEW = "review"  # the bridge could not import automatically
    IMPORTED = "imported"
    DISCARDED = "discarded"  # by the uploader, by review, or never finished
    FAILED = "failed"


OPEN_UPLOAD = (UploadStatus.OPEN, UploadStatus.SUBMITTED, UploadStatus.SCANNED, UploadStatus.REVIEW)

PROVENANCE = {
    UploadChannel.PATIENT: "EXT-PAT",
    UploadChannel.LINK: "EXT-PRV",
    UploadChannel.PROVIDER: "EXT-PRV",
    UploadChannel.DESK: "EXT-CD",
}


class EidIdentity(Base):
    """A ROeID / eIDAS identity linked to a requester account (SPEC § 4.1 method E). Only a
    hash of issuer and subject is kept; the CNP is never stored here."""

    __tablename__ = "eid_identity"

    id: Mapped[uuid.UUID] = _id()
    requester_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("requester.id"), unique=True)
    subject_hash: Mapped[str] = mapped_column(String(64), unique=True)  # sha256(issuer + " " + sub)
    linked_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class WebAuthnCredential(Base):
    """A security key or passkey of a staff member or a requester (SPEC D47, D49; M9)."""

    __tablename__ = "webauthn_credential"

    id: Mapped[uuid.UUID] = _id()
    owner_kind: Mapped[str] = mapped_column(String(10))  # staff | requester
    owner_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    credential_hash: Mapped[str] = mapped_column(String(64), unique=True)  # sha256 of the id
    credential_id: Mapped[bytes] = mapped_column(LargeBinary(1023))
    public_key: Mapped[bytes] = mapped_column(LargeBinary(1024))  # COSE_Key
    sign_count: Mapped[int] = mapped_column(Integer, default=0)
    name: Mapped[str] = mapped_column(String(60))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class WebAuthnChallenge(Base):
    """One challenge per session and purpose, used once (M9)."""

    __tablename__ = "webauthn_challenge"

    id: Mapped[uuid.UUID] = _id()
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    purpose: Mapped[str] = mapped_column(String(16))  # register | login
    challenge: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class EidFlowStatus(StrEnum):
    STARTED = "started"  # sent to the provider
    MATCHING = "matching"  # signed in; the bridge is matching the CNP
    DONE = "done"
    FAILED = "failed"


class EidFlow(Base):
    """One ROeID sign-in, from the redirect to the match result. Short-lived: purged after
    an hour; the sealed CNP is erased as soon as the bridge has answered."""

    __tablename__ = "eid_flow"

    id: Mapped[uuid.UUID] = _id()
    session_id: Mapped[str] = mapped_column(String(64), index=True)  # WebSession.id that started it
    state_hash: Mapped[str] = mapped_column(String(64), unique=True)
    nonce: Mapped[str] = mapped_column(String(64))
    verifier: Mapped[str] = mapped_column(String(128))
    purpose: Mapped[str] = mapped_column(String(8))  # login | link
    requester_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requester.id"))
    status: Mapped[str] = mapped_column(String(10), default=EidFlowStatus.STARTED)
    # After sign-in, until matched: CNP, names and birth date sealed with the eID key.
    identity_enc: Mapped[bytes | None] = mapped_column(
        LargeBinary().with_variant(mysql.VARBINARY(1024), "mysql", "mariadb")
    )
    birth_date: Mapped[date | None] = mapped_column(Date)
    hospital_key: Mapped[str | None] = mapped_column(String(64))  # set by the bridge on a match
    result: Mapped[str | None] = mapped_column(String(32))  # granted | no_match | too_young | ...
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class ProviderInstitution(Base):
    """A registered external provider (clinic, imaging centre, hospital) (SPEC § 3.2, M7)."""

    __tablename__ = "provider_institution"

    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(200))
    code: Mapped[str | None] = mapped_column(String(32), unique=True)  # fiscal code (CUI) or registry number
    email: Mapped[str | None] = mapped_column(String(254))  # institutional contact
    note: Mapped[str | None] = mapped_column(String(500))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    users: Mapped[list[ProviderUser]] = relationship(
        back_populates="institution", lazy="selectin", order_by="ProviderUser.username"
    )


class ProviderUser(Base):
    """A person at a registered provider: password + TOTP; the TOTP secret is sealed with
    the upload key, which the public site holds (it never holds the data key)."""

    __tablename__ = "provider_user"

    id: Mapped[uuid.UUID] = _id()
    institution_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("provider_institution.id"), index=True)
    username: Mapped[str] = mapped_column(String(254), unique=True)  # work email, lower case
    display_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret_enc: Mapped[bytes | None] = mapped_column(SECRET_BYTES)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    institution: Mapped[ProviderInstitution] = relationship(back_populates="users", lazy="joined")

    @property
    def usable(self) -> bool:
        return self.active and self.institution.active


class UploadLink(Base):
    """SPEC § 10.1: a one-time link for an outside provider, fixed to one patient. The
    provider opens it with a PIN given separately (phone or SMS)."""

    __tablename__ = "upload_link"

    id: Mapped[uuid.UUID] = _id()
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    pin_hash: Mapped[str] = mapped_column(String(64))
    patient_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("patient.id"), index=True)
    provider_name: Mapped[str] = mapped_column(String(200))
    note: Mapped[str | None] = mapped_column(String(500))
    quota_bytes: Mapped[int] = mapped_column(BigInteger)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    pin_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)  # the upload was submitted
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class Upload(Base):
    """A batch of files sent together (a CD folder, loose DICOM, a ZIP, PDFs, images)."""

    __tablename__ = "upload"

    id: Mapped[uuid.UUID] = _id()
    channel: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(10), default=UploadStatus.OPEN, index=True)
    # None only for a provider-account upload whose declared patient is not (yet) on the portal.
    patient_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("patient.id"), index=True)
    requester_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requester.id"), index=True)
    link_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("upload_link.id"))
    staff_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))  # desk ingest
    provider_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("provider_user.id"), index=True)
    # Provider accounts: the identity the provider declared (ID, CNP, name, birth date),
    # sealed with the upload key; the bridge resolves it in HippoBridge.
    declared_enc: Mapped[bytes | None] = mapped_column(
        LargeBinary().with_variant(mysql.VARBINARY(1024), "mysql", "mariadb")
    )
    hospital_key: Mapped[str | None] = mapped_column(String(64), index=True)  # as resolved by the bridge
    file_count: Mapped[int] = mapped_column(Integer, default=0)
    total_bytes: Mapped[int] = mapped_column(BigInteger, default=0)  # declared
    # What the browser read from the DICOM headers (untrusted; shown beside the bridge's own reading).
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    note: Mapped[str | None] = mapped_column(String(1000))  # from the uploader
    scan_result: Mapped[str | None] = mapped_column(String(200))
    match_result: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # from the bridge
    imported_study_uids: Mapped[list[str]] = mapped_column(JSON, default=list)
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("staff.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    review_note: Mapped[str | None] = mapped_column(Text)
    ip: Mapped[str | None] = mapped_column(String(45))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    submitted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    scanned_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    files_deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    files: Mapped[list[UploadFile]] = relationship(
        back_populates="upload", cascade="all, delete-orphan", lazy="selectin", order_by="UploadFile.name"
    )

    @property
    def provenance(self) -> str:
        return PROVENANCE[UploadChannel(self.channel)]

    @property
    def received_bytes(self) -> int:
        return sum(f.offset for f in self.files)


class UploadFile(Base):
    """One tus resource. Stored as sealed frames (``services.uploads``), never in clear."""

    __tablename__ = "upload_file"

    id: Mapped[uuid.UUID] = _id()
    upload_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("upload.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))  # relative path in the batch, cleaned
    length: Mapped[int] = mapped_column(BigInteger)
    offset: Mapped[int] = mapped_column(BigInteger, default=0)
    frames: Mapped[int] = mapped_column(Integer, default=0)
    stored: Mapped[int] = mapped_column(BigInteger, default=0)  # sealed bytes on disk, committed
    sha256: Mapped[str | None] = mapped_column(String(64))  # of the clear content, when complete
    kind: Mapped[str | None] = mapped_column(String(16))  # dicom | zip | pdf | jpeg | png | dropped
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    upload: Mapped[Upload] = relationship(back_populates="files")

    @property
    def complete(self) -> bool:
        return self.offset == self.length


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigId, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime)
    actor_type: Mapped[str] = mapped_column(String(16))  # staff | requester | bridge | system | anonymous
    actor_id: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    subject_type: Mapped[str | None] = mapped_column(String(32))
    subject_id: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(45))
    ua_hash: Mapped[str | None] = mapped_column(String(16))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))

    __table_args__ = (Index(None, "subject_type", "subject_id"), Index(None, "ts"))


class AuditHead(Base):
    """Single row: the chain tip. Locked while appending, so entries form one chain."""

    __tablename__ = "audit_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    last_id: Mapped[int] = mapped_column(BigInteger, default=0)
    last_hash: Mapped[str] = mapped_column(String(64))


# -- sessions and rate limiting ---------------------------------------------------------


class WebSession(Base):
    """Server-side session. The cookie holds a random token; the table only its SHA-256."""

    __tablename__ = "web_session"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # sha256(token)
    kind: Mapped[str] = mapped_column(String(16))  # staff | requester
    subject_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    auth_level: Mapped[str] = mapped_column(String(16), default="none")  # none | password | mfa
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    reauth_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    ip: Mapped[str | None] = mapped_column(String(45))
    # Requester flows in progress: the ticket being redeemed, the SMS code sent, and the
    # proof-of-work counter (each challenge is valid once).
    pending_ticket_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    pending_recovery_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    pending_phone: Mapped[str | None] = mapped_column(String(16))  # confirmed by SMS, not yet used
    release_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # third-party link opened with its PIN
    share_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # doctor share opened with its PIN
    upload_link_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # provider link opened with its PIN
    otp_challenge_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    pow_seq: Mapped[int] = mapped_column(Integer, default=0)


class RateCounter(Base):
    """Fixed-window counters and escalating lockouts (SECURITY § 3.2)."""

    __tablename__ = "rate_counter"

    key: Mapped[str] = mapped_column(String(190), primary_key=True)  # utf8mb4 index limit
    window_start: Mapped[datetime] = mapped_column(UTCDateTime)
    count: Mapped[int] = mapped_column(Integer, default=0)
    strikes: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)


class PatientSearchStatus(StrEnum):
    PENDING = "pending"
    DONE = "done"
    FAILED = "failed"


class PatientSearch(Base):
    """A staff search for a patient in HippoBridge, answered by the bridge (``patient.search``).
    The query (a CNP or a name) is sealed with the upload key and erased at the answer; the
    candidates are kept for an hour for the staff member who asked."""

    __tablename__ = "patient_search"

    id: Mapped[uuid.UUID] = _id()
    staff_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("staff.id"), index=True)
    status: Mapped[str] = mapped_column(String(8), default=PatientSearchStatus.PENDING)
    query_enc: Mapped[bytes | None] = mapped_column(
        LargeBinary().with_variant(mysql.VARBINARY(512), "mysql", "mariadb")
    )
    candidates: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)


class Setting(Base):
    """An operational parameter changed in the portal (SPEC D98). A row overrides the environment
    default of the same name; deleting the row restores the default."""

    __tablename__ = "setting"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON)
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
