"""ROeID / eIDAS sign-in (SPEC § 4.1 method E, § 4.2, § 4.4; M8).

1. ``start``: a flow bound to the browser's session, with state, nonce and PKCE verifier.
2. ``finish_signin``: the verified ID token signs the person in (account found by the hash
   of issuer and subject, or created), or links the identity to the signed-in account.
3. If the token carries a CNP, it is sealed with the eID key and the bridge matches it in
   HippoBridge (``eid.match``); the portal learns only the hospital patient key.
4. ``settle``: on a match, the person gets their own-records grant (basis E, relation self),
   from ``eid_min_age`` on.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit
from airlock.portal.access.policy import age_on, local_date
from airlock.portal.crypto import SecretBox, token_hash
from airlock.portal.models import (
    AccessGrant,
    Basis,
    EidFlow,
    EidFlowStatus,
    EidIdentity,
    GrantScope,
    GrantStatus,
    Relation,
    Requester,
)
from airlock.portal.oidc import pkce
from airlock.portal.services import grants
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.jobs_portal import enqueue_once
from airlock.portal.services.patients import patient_by_key
from airlock.portal.services.uploads import cnp_valid
from airlock.shared.bridge_protocol import JobType
from airlock.shared.db import utcnow

FLOW_TTL = timedelta(minutes=10)  # to come back from the provider
MATCH_TTL = timedelta(minutes=30)  # for the bridge to answer
KEEP = timedelta(hours=1)


def box_for(settings: PortalSettings) -> SecretBox:
    key = settings.eid_key.get_secret_value()
    if not key:
        raise RuntimeError("AIRLOCK_EID_KEY is not set")
    return SecretBox(key)


def subject_hash(issuer: str, subject: str) -> str:
    return hashlib.sha256(f"{issuer} {subject}".encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Started:
    flow: EidFlow
    state: str
    challenge: str


def start(db: Session, *, session_id: str, purpose: str, requester_id: uuid.UUID | None) -> Started:
    if purpose not in ("login", "link") or (purpose == "link") != (requester_id is not None):
        raise RuleViolation("eid.bad_purpose")
    state = secrets.token_urlsafe(32)
    verifier, challenge = pkce()
    flow = EidFlow(
        id=uuid.uuid4(),
        session_id=session_id,
        state_hash=token_hash(state),
        nonce=secrets.token_urlsafe(24),
        verifier=verifier,
        purpose=purpose,
        requester_id=requester_id,
        status=EidFlowStatus.STARTED,
        expires_at=utcnow() + FLOW_TTL,
    )
    db.add(flow)
    db.flush()
    return Started(flow, state, challenge)


def by_state(db: Session, state: str, session_id: str) -> EidFlow | None:
    """The flow this browser started, still waiting for the provider."""
    if not state or len(state) > 100:
        return None
    flow = db.scalar(select(EidFlow).where(EidFlow.state_hash == token_hash(state)).with_for_update())
    if (
        flow is None
        or not secrets.compare_digest(flow.session_id, session_id)
        or flow.status != EidFlowStatus.STARTED
        or flow.expires_at <= utcnow()
    ):
        return None
    return flow


def _names(claims: dict[str, Any]) -> tuple[str, str]:
    family = " ".join(str(claims.get("family_name", "") or "").split())[:64]
    given = " ".join(str(claims.get("given_name", "") or "").split())[:64]
    return family, given


def _birth(claims: dict[str, Any]) -> date | None:
    try:
        return date.fromisoformat(str(claims.get("birthdate", ""))[:10])
    except ValueError:
        return None


def finish_signin(
    db: Session,
    settings: PortalSettings,
    flow: EidFlow,
    claims: dict[str, Any],
    *,
    locale: str,
    ip: str | None,
) -> Requester:
    """The ID token was verified: the account to sign in (login) or the one just linked."""
    subject = subject_hash(settings.eid_issuer, str(claims["sub"]))
    identity = db.scalar(select(EidIdentity).where(EidIdentity.subject_hash == subject))
    family, given = _names(claims)
    now = utcnow()
    if flow.purpose == "link":
        account = db.get(Requester, flow.requester_id)
        if account is None or not account.active:
            raise RuleViolation("eid.account_gone")
        if identity is not None and identity.requester_id != account.id:
            raise RuleViolation("eid.linked_elsewhere")
        own = db.scalar(select(EidIdentity).where(EidIdentity.requester_id == account.id))
        if own is not None and own.subject_hash != subject:
            raise RuleViolation("eid.other_identity")
        if own is None:
            identity = EidIdentity(requester_id=account.id, subject_hash=subject)
            db.add(identity)
        action = "eid.link"
    elif identity is not None:
        found = db.get(Requester, identity.requester_id)
        if found is None or not found.active:
            raise RuleViolation("eid.account_closed")
        account = found
        action = "eid.login"
    else:
        name = f"{given} {family}".strip() or "—"
        account = Requester(display_name=name[:200], locale=locale, active=True)
        db.add(account)
        db.flush()
        identity = EidIdentity(requester_id=account.id, subject_hash=subject)
        db.add(identity)
        action = "eid.account_create"
    if identity is not None:
        identity.last_used_at = now
    account.last_login_at = now
    flow.requester_id = account.id
    flow.birth_date = _birth(claims)
    db.flush()
    audit.record(
        db,
        actor_type="requester",
        actor_id=account.id,
        action=action,
        subject_type="requester",
        subject_id=account.id,
        ip=ip,
        details={"flow": str(flow.id), "acr": str(claims.get("acr", ""))[:64]},
    )

    cnp = str(claims.get(settings.eid_cnp_claim, "") or "").strip()
    if cnp_valid(cnp) and flow.birth_date and family and given:
        raw = json.dumps(
            {"cnp": cnp, "family": family, "given": given, "birth": flow.birth_date.isoformat()},
            separators=(",", ":"),
        ).encode()
        flow.identity_enc = box_for(settings).seal(raw, f"eid:{flow.id}")
        flow.status = EidFlowStatus.MATCHING
        flow.expires_at = now + MATCH_TTL
        enqueue_once(db, JobType.EID_MATCH, {"flow_id": str(flow.id)})
    else:
        flow.status, flow.result = EidFlowStatus.DONE, "no_cnp"  # foreign eIDAS: account only
    return account


def identity_for_bridge(settings: PortalSettings, flow: EidFlow) -> dict[str, str] | None:
    if flow.identity_enc is None or flow.status != EidFlowStatus.MATCHING:
        return None
    data: dict[str, str] = json.loads(box_for(settings).open(flow.identity_enc, f"eid:{flow.id}"))
    return data


def record_match(db: Session, flow_id: uuid.UUID, hospital_key: str) -> None:
    """The bridge answered: the CNP is erased whatever the outcome."""
    flow = db.get(EidFlow, flow_id, with_for_update=True)
    if flow is None:
        return
    flow.identity_enc = None
    if flow.status == EidFlowStatus.MATCHING:
        flow.status = EidFlowStatus.DONE
        flow.hospital_key = hospital_key[:64] or None
        flow.result = "matched" if hospital_key else "no_match"


def match_failed(db: Session, flow_id: uuid.UUID) -> None:
    flow = db.get(EidFlow, flow_id, with_for_update=True)
    if flow is not None:
        flow.identity_enc = None
        if flow.status == EidFlowStatus.MATCHING:
            flow.status, flow.result = EidFlowStatus.FAILED, "match_failed"


def settle(db: Session, settings: PortalSettings, flow: EidFlow) -> str:
    """After a match, the own-records grant (once). Returns the outcome shown to the person."""
    if flow.result != "matched" or flow.requester_id is None or not flow.hospital_key:
        return flow.result or "pending"
    patient = patient_by_key(db, flow.hospital_key)
    if patient is None:
        flow.result = "no_patient"
        return flow.result
    today = local_date(utcnow(), settings.timezone)
    if patient.birth_date != flow.birth_date or age_on(patient.birth_date, today) < settings.eid_min_age:
        flow.result = "too_young" if patient.birth_date == flow.birth_date else "no_match"
        return flow.result
    existing = db.scalar(
        select(AccessGrant.id).where(
            AccessGrant.requester_id == flow.requester_id,
            AccessGrant.patient_id == patient.id,
            AccessGrant.relation == Relation.SELF,
            AccessGrant.scope == GrantScope.WINDOW,
            AccessGrant.status == GrantStatus.ACTIVE,
        )
    )
    if existing is None:
        try:
            grants.create_grant(
                db,
                requester_id=flow.requester_id,
                patient=patient,
                relation=Relation.SELF,
                basis=Basis.EID,
                scope=GrantScope.WINDOW,
                staff_id=None,
                tz=settings.timezone,
            )
        except RuleViolation as exc:
            flow.result = exc.code.removeprefix("grant.")[:32]
            return flow.result
    flow.result = "granted"
    return flow.result


def purge(db: Session) -> int:
    result = db.execute(delete(EidFlow).where(EidFlow.expires_at < utcnow() - KEEP))
    return int(result.rowcount or 0)  # type: ignore[attr-defined]
