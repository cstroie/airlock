"""Tickets (SPEC § 4.1, method T): issued at the desk, redeemed online with an SMS code.

Issue: the desk has checked the receiver's ID and relationship; the ticket names the
visit's studies, the receiver and the phone confirmed in person. Redemption creates a
visit-scoped grant through the same rules as any grant (restrictions, ages).
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from datetime import date, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session, object_session

from airlock.portal import audit
from airlock.portal.access.policy import local_date, may_create_grant
from airlock.portal.models import (
    AccessGrant,
    Basis,
    GrantScope,
    Patient,
    Relation,
    Requester,
    Study,
    Ticket,
    TicketAccession,
    TicketStatus,
)
from airlock.portal.services import grants
from airlock.portal.services.codes import code_hash, mask_phone, new_code, normalise_code
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow

DESKS = ("radiology", "orthopedics")
ID_DOCUMENTS = ("id_card", "passport", "residence")
TICKET_RELATIONS = (Relation.SELF, Relation.PARENT, Relation.GUARDIAN, Relation.INSTITUTION)
SCOPES = ("visit", "window")
DECISION_RELATIONS = (Relation.GUARDIAN, Relation.INSTITUTION)
MAX_WRONG_CODES = 5
_LAST4 = re.compile(r"[A-Z0-9]{4}")


def ticketable_studies(db: Session, patient_id: uuid.UUID) -> list[Study]:
    """Studies a ticket may name: listed, not withdrawn, with an accession number."""
    stmt = (
        select(Study)
        .where(Study.patient_id == patient_id, Study.withdrawn_at.is_(None), Study.accession.is_not(None))
        .order_by(Study.study_date.desc(), Study.accession)
    )
    return list(db.scalars(stmt))


def issue(
    db: Session,
    *,
    key: bytes,
    patient: Patient,
    accessions: Iterable[str],
    desk: str,
    receiver_name: str,
    relation: str,
    id_document: str,
    id_last4: str,
    phone: str,
    locale: str,
    staff_id: uuid.UUID,
    valid_days: int,
    tz: str,
    scope: str = "visit",
    valid_until: datetime | None = None,
    decision_ref: str = "",
) -> tuple[Ticket, str]:
    """Create a ticket; returns it with the clear code, which is shown once (printed).

    ``scope="window"`` is method D (SPEC § 4.1): full access for the linked patient. It
    names no studies; guardians and institutions need the decision's reference, and the
    grant ends with the decision when ``valid_until`` is given."""
    name = " ".join(receiver_name.split())
    last4 = id_last4.strip().upper()
    chosen = sorted(set(accessions))
    if not name:
        raise RuleViolation("ticket.receiver_required")
    if desk not in DESKS:
        raise RuleViolation("ticket.bad_desk")
    if id_document not in ID_DOCUMENTS or not _LAST4.fullmatch(last4):
        raise RuleViolation("ticket.bad_document")
    try:
        rel = Relation(relation)
    except ValueError as exc:
        raise RuleViolation("ticket.bad_relation") from exc
    if rel not in TICKET_RELATIONS:
        raise RuleViolation("ticket.bad_relation")
    if scope not in SCOPES:
        raise RuleViolation("ticket.bad_scope")
    decision = " ".join(decision_ref.split())[:200]
    if scope == "window":
        chosen = []
        if rel in DECISION_RELATIONS and not decision:
            raise RuleViolation("ticket.decision_required")
        if valid_until is not None and valid_until <= utcnow():
            raise RuleViolation("ticket.decision_ended")
    else:
        decision, valid_until = "", None
        available = {s.accession for s in ticketable_studies(db, patient.id)}
        if not chosen:
            raise RuleViolation("ticket.no_studies")
        if not set(chosen) <= available:
            raise RuleViolation("ticket.unknown_study")
    basis = Basis.DESK if scope == "window" else Basis.TICKET

    # The account behind this phone, if any, must not be restricted for this patient.
    holder = db.scalar(select(Requester).where(Requester.phone_e164 == phone))
    restricted = holder is not None and grants.is_restricted(db, patient.id, holder.id)
    allowed = may_create_grant(
        relation=rel,
        basis=basis,
        patient=patient,
        today=local_date(utcnow(), tz),
        restricted=restricted,
    )
    if not allowed:
        raise RuleViolation(f"grant.{allowed.reason}")

    for _ in range(5):  # a collision in 60 bits is not expected; the unique index decides
        code = new_code()
        digest = code_hash(key, code)
        if db.scalar(select(Ticket.id).where(Ticket.code_hash == digest)) is None:
            break
    else:  # pragma: no cover
        raise RuntimeError("could not draw a unique ticket code")
    now = utcnow()
    ticket = Ticket(
        code_hash=digest,
        patient_id=patient.id,
        desk=desk,
        receiver_name=name[:200],
        relation=rel,
        id_document=id_document,
        id_last4=last4,
        phone_e164=phone,
        locale=locale,
        issued_by=staff_id,
        issued_at=now,
        expires_at=now + timedelta(days=valid_days),
        status=TicketStatus.ISSUED,
        scope=scope,
        valid_until=valid_until,
        decision_ref=decision or None,
        failed_codes=0,
        accessions=[TicketAccession(accession=a) for a in chosen],
    )
    db.add(ticket)
    db.flush()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="ticket.issue",
        subject_type="patient",
        subject_id=patient.id,
        details={
            "ticket": str(ticket.id),
            "desk": desk,
            "relation": rel,
            "receiver": name,
            "document": f"{id_document}:{last4}",
            "phone": mask_phone(phone),
            "accessions": chosen,
            "scope": scope,
            "decision": decision or None,
            "valid_until": valid_until.isoformat() if valid_until else None,
        },
    )
    return ticket, code


def find(db: Session, key: bytes, raw_code: str) -> Ticket | None:
    """A redeemable ticket for this code, or None (unknown, used, locked, revoked or expired:
    the caller shows one answer for all, SECURITY § 3.3)."""
    code = normalise_code(raw_code)
    if code is None:
        return None
    ticket = db.scalar(select(Ticket).where(Ticket.code_hash == code_hash(key, code)))
    return ticket if ticket is not None and redeemable(ticket) else None


def redeemable(ticket: Ticket) -> bool:
    return ticket.status == TicketStatus.ISSUED and ticket.expires_at > utcnow()


def wrong_code(db: Session, ticket: Ticket, ip: str | None) -> bool:
    """Count a wrong SMS code. True when the ticket is now locked (desk re-issues)."""
    ticket.failed_codes += 1
    if ticket.failed_codes < MAX_WRONG_CODES:
        return False
    ticket.status = TicketStatus.LOCKED
    audit.record(
        db,
        actor_type="anonymous",
        actor_id=None,
        action="ticket.locked",
        subject_type="patient",
        subject_id=ticket.patient_id,
        ip=ip,
        details={"ticket": str(ticket.id)},
    )
    return True


def redeem(db: Session, ticket: Ticket, requester: Requester, *, tz: str, ip: str | None) -> AccessGrant:
    """Turn the ticket into a grant for ``requester``: visit (T) or full window (D).
    Rules are re-checked here."""
    if not redeemable(ticket):
        raise RuleViolation("ticket.not_redeemable")
    if requester.phone_e164 != ticket.phone_e164:
        raise RuleViolation("ticket.phone_mismatch")
    patient = db.get(Patient, ticket.patient_id)
    assert patient is not None
    grant = grants.create_grant(
        db,
        requester_id=requester.id,
        patient=patient,
        relation=Relation(ticket.relation),
        basis=Basis.DESK if ticket.scope == "window" else Basis.TICKET,
        scope=GrantScope.WINDOW if ticket.scope == "window" else GrantScope.VISIT,
        accessions=ticket.accession_list,
        valid_until=ticket.valid_until,
        staff_id=None,
        tz=tz,
    )
    ticket.status = TicketStatus.REDEEMED
    ticket.redeemed_at = utcnow()
    ticket.requester_id = requester.id
    ticket.grant_id = grant.id
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester.id,
        action="ticket.redeem",
        subject_type="patient",
        subject_id=patient.id,
        ip=ip,
        details={"ticket": str(ticket.id), "grant": str(grant.id)},
    )
    return grant


def revoke(db: Session, ticket: Ticket, *, staff_id: uuid.UUID, ip: str | None) -> None:
    if ticket.status != TicketStatus.ISSUED:
        raise RuleViolation("ticket.not_redeemable")
    ticket.status = TicketStatus.REVOKED
    ticket.revoked_by, ticket.revoked_at = staff_id, utcnow()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="ticket.revoke",
        subject_type="patient",
        subject_id=ticket.patient_id,
        ip=ip,
        details={"ticket": str(ticket.id)},
    )


def visit_date(ticket: Ticket) -> date | None:
    """Most recent study date among the ticket's studies (printed on the ticket)."""
    db = object_session(ticket)
    if db is None or not ticket.accessions:
        return None
    stmt = select(func.max(Study.study_date)).where(
        Study.patient_id == ticket.patient_id, Study.accession.in_(ticket.accession_list)
    )
    found: date | None = db.scalar(stmt)
    return found


def for_patient(db: Session, patient_id: uuid.UUID) -> list[Ticket]:
    stmt = select(Ticket).where(Ticket.patient_id == patient_id).order_by(Ticket.issued_at.desc()).limit(50)
    return list(db.scalars(stmt))
