"""Security keys and passkeys (WebAuthn) for staff and requesters (SPEC D47, D49; M9).

The challenge is kept on the server, bound to the browser's session and purpose, and used
once. Keys are found by a hash of their credential id; the id itself is kept to list it in
``allowCredentials``.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from airlock.portal import audit, webauthn
from airlock.portal.models import WebAuthnChallenge, WebAuthnCredential
from airlock.portal.services.errors import RuleViolation
from airlock.portal.webauthn import WebAuthnError, b64url_decode
from airlock.shared.db import utcnow

CHALLENGE_TTL = timedelta(minutes=5)
MAX_KEYS = 10


def _hash(credential_id: bytes) -> str:
    return hashlib.sha256(credential_id).hexdigest()


def issue(db: Session, session_id: str, purpose: str) -> str:
    db.execute(
        delete(WebAuthnChallenge).where(
            WebAuthnChallenge.session_id == session_id, WebAuthnChallenge.purpose == purpose
        )
    )
    challenge = webauthn.new_challenge()
    db.add(
        WebAuthnChallenge(
            session_id=session_id, purpose=purpose, challenge=challenge, expires_at=utcnow() + CHALLENGE_TTL
        )
    )
    db.flush()
    return challenge


def _consume(db: Session, session_id: str, purpose: str) -> str:
    """The session's pending challenge, removed whatever happens next."""
    row = db.scalar(
        select(WebAuthnChallenge)
        .where(WebAuthnChallenge.session_id == session_id, WebAuthnChallenge.purpose == purpose)
        .with_for_update()
    )
    if row is None:
        raise RuleViolation("webauthn.expired")
    db.delete(row)
    db.flush()
    if row.expires_at <= utcnow():
        raise RuleViolation("webauthn.expired")
    return row.challenge


def keys(db: Session, kind: str, owner_id: uuid.UUID) -> list[WebAuthnCredential]:
    return list(
        db.scalars(
            select(WebAuthnCredential)
            .where(WebAuthnCredential.owner_kind == kind, WebAuthnCredential.owner_id == owner_id)
            .order_by(WebAuthnCredential.created_at)
        )
    )


def creation_options(
    db: Session,
    *,
    session_id: str,
    kind: str,
    owner_id: uuid.UUID,
    user_name: str,
    display_name: str,
    origin: str,
) -> dict[str, Any]:
    return webauthn.creation_options(
        rp_id=webauthn.rp_id_for(origin),
        rp_name="Airlock",
        user_id=owner_id.bytes,
        user_name=user_name,
        display_name=display_name,
        challenge=issue(db, session_id, "register"),
        exclude=[k.credential_id for k in keys(db, kind, owner_id)],
    )


def request_options(
    db: Session, *, session_id: str, kind: str, owner_id: uuid.UUID, origin: str
) -> dict[str, Any]:
    return webauthn.request_options(
        rp_id=webauthn.rp_id_for(origin),
        challenge=issue(db, session_id, "login"),
        allow=[k.credential_id for k in keys(db, kind, owner_id)],
    )


def _field(form: dict[str, str], name: str, limit: int) -> bytes:
    value = form.get(name, "")
    if not value or len(value) > limit:
        raise RuleViolation("webauthn.failed")
    try:
        return b64url_decode(value)
    except WebAuthnError as exc:
        raise RuleViolation("webauthn.failed") from exc


def register(
    db: Session,
    *,
    session_id: str,
    kind: str,
    owner_id: uuid.UUID,
    name: str,
    form: dict[str, str],
    origin: str,
    ip: str | None,
) -> WebAuthnCredential:
    challenge = _consume(db, session_id, "register")
    if len(keys(db, kind, owner_id)) >= MAX_KEYS:
        raise RuleViolation("webauthn.too_many")
    label = " ".join(name.split())[:60] or "—"
    try:
        result = webauthn.verify_registration(
            client_data_json=_field(form, "client_data", 4000),
            attestation_object=_field(form, "attestation", 8000),
            challenge=challenge,
            origin=origin,
            rp_id=webauthn.rp_id_for(origin),
        )
    except WebAuthnError as exc:
        audit.record(
            db,
            actor_type=kind,
            actor_id=owner_id,
            action="webauthn.register_refused",
            ip=ip,
            details={"why": str(exc)},
        )
        raise RuleViolation("webauthn.failed") from exc
    digest = _hash(result.credential_id)
    if db.scalar(select(WebAuthnCredential.id).where(WebAuthnCredential.credential_hash == digest)):
        raise RuleViolation("webauthn.duplicate")
    cred = WebAuthnCredential(
        owner_kind=kind,
        owner_id=owner_id,
        credential_hash=digest,
        credential_id=result.credential_id,
        public_key=result.public_key,
        sign_count=result.sign_count,
        name=label,
    )
    db.add(cred)
    db.flush()
    audit.record(
        db,
        actor_type=kind,
        actor_id=owner_id,
        action="webauthn.register",
        subject_type=kind,
        subject_id=owner_id,
        ip=ip,
        details={"key": str(cred.id), "name": label},
    )
    return cred


def authenticate(
    db: Session,
    *,
    session_id: str,
    kind: str,
    owner_id: uuid.UUID,
    form: dict[str, str],
    origin: str,
) -> WebAuthnCredential:
    """The key that signed the session's challenge; RuleViolation otherwise."""
    challenge = _consume(db, session_id, "login")
    credential_id = _field(form, "credential_id", 1400)
    cred = db.scalar(
        select(WebAuthnCredential)
        .where(WebAuthnCredential.credential_hash == _hash(credential_id))
        .with_for_update()
    )
    if cred is None or cred.owner_kind != kind or cred.owner_id != owner_id:
        raise RuleViolation("webauthn.failed")
    try:
        cred.sign_count = webauthn.verify_assertion(
            public_key=cred.public_key,
            stored_count=cred.sign_count,
            client_data_json=_field(form, "client_data", 4000),
            authenticator_data=_field(form, "authenticator_data", 4000),
            signature=_field(form, "signature", 1000),
            challenge=challenge,
            origin=origin,
            rp_id=webauthn.rp_id_for(origin),
        )
    except WebAuthnError as exc:
        raise RuleViolation("webauthn.failed") from exc
    cred.last_used_at = utcnow()
    return cred


def remove(db: Session, *, kind: str, owner_id: uuid.UUID, key_id: uuid.UUID, ip: str | None) -> None:
    cred = db.get(WebAuthnCredential, key_id)
    if cred is None or cred.owner_kind != kind or cred.owner_id != owner_id:
        raise RuleViolation("webauthn.not_found")
    db.delete(cred)
    audit.record(
        db,
        actor_type=kind,
        actor_id=owner_id,
        action="webauthn.remove",
        subject_type=kind,
        subject_id=owner_id,
        ip=ip,
        details={"key": str(key_id), "name": cred.name},
    )


def remove_all(db: Session, kind: str, owner_id: uuid.UUID) -> int:
    """When an account's second factor is reset by an administrator."""
    result = db.execute(
        delete(WebAuthnCredential).where(
            WebAuthnCredential.owner_kind == kind, WebAuthnCredential.owner_id == owner_id
        )
    )
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


def purge(db: Session) -> int:
    result = db.execute(delete(WebAuthnChallenge).where(WebAuthnChallenge.expires_at < utcnow()))
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


def options_json(options: dict[str, Any]) -> str:
    """For a ``<script type="application/json">`` block: no ``</`` can close it early."""
    return json.dumps(options, separators=(",", ":")).replace("<", "\\u003c")
