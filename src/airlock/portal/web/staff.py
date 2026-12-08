"""Staff back-office (internal network only): login with second factor, restrictions, admin.

Login is a short state machine on the server-side session:
``none`` → password ok → ``password`` → (change password) → (enrol TOTP) → TOTP ok → ``mfa``.
The session token is replaced at each step.
"""

from __future__ import annotations

import base64
import re
import uuid
from datetime import date, datetime, time
from typing import Annotated
from zoneinfo import ZoneInfo

import segno
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal import audit, languages, ratelimit, sse
from airlock.portal.access.deps import StaffContext, client_ip, public, require
from airlock.portal.access.permissions import Perm
from airlock.portal.access.policy import age_on, local_date
from airlock.portal.crypto import SecretBox, verify_password
from airlock.portal.database import DB
from airlock.portal.i18n import LOCALE_COOKIE, current_locale, gettext
from airlock.portal.locale_middleware import ONE_YEAR
from airlock.portal.models import (
    AccessGrant,
    AuditLog,
    GrantStatus,
    Patient,
    PatientSearch,
    ProviderInstitution,
    ProviderUser,
    Relation,
    Requester,
    Restriction,
    Staff,
    Study,
    Ticket,
    WebSession,
)
from airlock.portal.services import grants as grant_service
from airlock.portal.services import live, passkeys, patient_search, restrictions, staff_accounts
from airlock.portal.services import tickets as ticket_service
from airlock.portal.services.codes import format_code, normalise_phone, ticket_key
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.jobs_portal import enqueue_once
from airlock.portal.services.patients import known_keys, patient_by_key
from airlock.portal.services.requesters import short_name
from airlock.portal.sessions import AuthLevel, Sessions
from airlock.portal.templating import render
from airlock.shared import cnp
from airlock.shared.bridge_protocol import JobType
from airlock.shared.db import utcnow

router = APIRouter()

PreLogin = Annotated[WebSession | None, Depends(public(session_csrf=True))]


def _sessions(request: Request) -> Sessions:
    sessions: Sessions = request.app.state.sessions
    return sessions


def _box(request: Request) -> SecretBox:
    box: SecretBox = request.app.state.box
    return box


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _desk(ctx: StaffContext | None, ws: WebSession | None = None) -> dict[str, object]:
    if ctx is None:
        return {"badge": None, "staff": None, "csrf": None}
    roles = sorted(ctx.roles)
    return {"badge": roles, "staff": ctx.staff.display_name, "csrf": ctx.session.csrf_token}


def _page(
    request: Request, template: str, ctx: StaffContext | None, status_code: int = 200, **context: object
) -> HTMLResponse:
    return render(request, template, status_code=status_code, desk=_desk(ctx), ctx=ctx, **context)


# -- login ------------------------------------------------------------------------------


def _ensure_prelogin(request: Request, db: Session, ws: WebSession | None) -> tuple[WebSession, str | None]:
    """A pre-login session carries the CSRF token of the login form."""
    if ws is not None:
        return ws, None
    return _sessions(request).start(db, ip=client_ip(request))


@router.get("/login", name="staff_login", response_class=HTMLResponse)
def login_form(request: Request, db: DB, ws: PreLogin) -> Response:
    if ws is not None and ws.auth_level == AuthLevel.MFA:
        return _see_other(str(request.url_for("staff_home")))
    ws, token = _ensure_prelogin(request, db, ws)
    response = render(request, "staff/login.html", desk=_desk(None), csrf=ws.csrf_token, error=None)
    if token:
        _sessions(request).set_cookie(response, token)
    return response


@router.post("/login", name="staff_login_post")
def login(
    request: Request,
    db: DB,
    ws: PreLogin,
    username: Annotated[str, Form(max_length=64)],
    password: Annotated[str, Form(max_length=256)],
) -> Response:
    ip = client_ip(request) or "-"
    name = username.strip().lower()
    key = f"login:{name}:{ip}"

    def fail(error: str) -> HTMLResponse:
        assert ws is not None
        return render(
            request,
            "staff/login.html",
            status_code=401,
            desk=_desk(None),
            csrf=ws.csrf_token,
            error=error,
            username=name,
        )

    if ratelimit.locked_until(db, key) or not ratelimit.hit(
        db, f"login-acct:{name}", ratelimit.LOGIN_ACCOUNT
    ):
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="staff.login_locked",
            ip=ip,
            user_agent=request.headers.get("user-agent"),
            details={"username": name},
        )
        return fail("staff.login.locked")
    staff = staff_accounts.by_username(db, name)
    ok = verify_password(staff.password_hash if staff else None, password)
    if not ok or staff is None or not staff.active:
        ratelimit.failure(db, key, ratelimit.LOGIN)
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="staff.login_failed",
            ip=ip,
            user_agent=request.headers.get("user-agent"),
            details={"username": name},
        )
        return fail("staff.login.invalid")

    ratelimit.success(db, key)
    _ws, token = _sessions(request).elevate(db, ws, subject_id=staff.id, auth_level=AuthLevel.PASSWORD, ip=ip)
    if staff.must_change_password:
        target = "staff_password"
    elif staff.totp_secret_enc is None:
        target = "staff_enrol"
    elif passkeys.keys(db, "staff", staff.id):
        target = "staff_key"
    else:
        target = "staff_totp"
    response = _see_other(str(request.url_for(target)))
    _sessions(request).set_cookie(response, token)
    return response


def _pending(request: Request, db: Session, ws: WebSession | None) -> Staff:
    """Staff member half-way through login (password checked, second factor pending)."""
    if ws is None or ws.auth_level != AuthLevel.PASSWORD or ws.subject_id is None:
        raise HTTPException(status_code=303, headers={"Location": str(request.url_for("staff_login"))})
    staff = db.get(Staff, ws.subject_id)
    if staff is None or not staff.active:
        raise HTTPException(status_code=303, headers={"Location": str(request.url_for("staff_login"))})
    return staff


@router.get("/login/password", name="staff_password", response_class=HTMLResponse)
def password_form(request: Request, db: DB, ws: PreLogin) -> Response:
    staff = _pending(request, db, ws)
    assert ws is not None
    return render(
        request,
        "staff/password.html",
        desk=_desk(None),
        csrf=ws.csrf_token,
        error=None,
        name=staff.display_name,
    )


@router.post("/login/password", name="staff_password_post")
def password_change(
    request: Request,
    db: DB,
    ws: PreLogin,
    password: Annotated[str, Form(max_length=256)],
    confirm: Annotated[str, Form(max_length=256)],
) -> Response:
    staff = _pending(request, db, ws)
    assert ws is not None
    error = "password.mismatch" if password != confirm else None
    if error is None:
        try:
            staff_accounts.change_password(db, staff, password)
        except RuleViolation as exc:
            error = exc.code
    if error:
        return render(
            request,
            "staff/password.html",
            status_code=400,
            desk=_desk(None),
            csrf=ws.csrf_token,
            error=error,
            name=staff.display_name,
        )
    target = "staff_enrol" if staff.totp_secret_enc is None else "staff_totp"
    return _see_other(str(request.url_for(target)))


def _qr_data_uri(uri: str) -> str:
    # Standalone SVG (with xmlns) as a data URI: allowed by the CSP (img-src data:), no file written.
    qr: str = segno.make(uri, error="m").svg_data_uri(scale=5, dark="#1c2330", light="#ffffff")
    return qr


@router.get("/login/totp/enrol", name="staff_enrol", response_class=HTMLResponse)
def enrol_form(request: Request, db: DB, ws: PreLogin) -> Response:
    staff = _pending(request, db, ws)
    assert ws is not None
    if staff.must_change_password:
        return _see_other(str(request.url_for("staff_password")))
    if staff.totp_secret_enc is not None:
        return _see_other(str(request.url_for("staff_totp")))
    secret = staff_accounts.new_totp_secret()
    return _enrol_page(request, ws, staff, secret, None, 200)


def _enrol_page(
    request: Request, ws: WebSession, staff: Staff, secret: str, error: str | None, status: int
) -> HTMLResponse:
    # The secret travels in the form sealed to this session: confidential and tamper-proof.
    sealed = base64.urlsafe_b64encode(_box(request).seal(secret.encode(), "enrol" + ws.id)).decode()
    uri = staff_accounts.provisioning_uri(secret, staff, request.app.state.settings.totp_issuer)
    grouped = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
    return render(
        request,
        "staff/enrol.html",
        status_code=status,
        desk=_desk(None),
        csrf=ws.csrf_token,
        error=error,
        qr=_qr_data_uri(uri),
        secret=grouped,
        sealed=sealed,
    )


@router.post("/login/totp/enrol", name="staff_enrol_post")
def enrol(
    request: Request,
    db: DB,
    ws: PreLogin,
    sealed: Annotated[str, Form(max_length=512)],
    code: Annotated[str, Form(max_length=12)],
) -> Response:
    staff = _pending(request, db, ws)
    assert ws is not None
    if staff.must_change_password or staff.totp_secret_enc is not None:
        raise HTTPException(status_code=403)
    try:
        secret = _box(request).open(base64.urlsafe_b64decode(sealed.encode()), "enrol" + ws.id).decode()
    except Exception as exc:
        raise HTTPException(status_code=403) from exc
    if not staff_accounts.enrol_totp(db, staff, secret, code, _box(request)):
        return _enrol_page(request, ws, staff, secret, "staff.totp.invalid", 400)
    return _complete_login(request, db, ws, staff)


@router.get("/login/totp", name="staff_totp", response_class=HTMLResponse)
def totp_form(request: Request, db: DB, ws: PreLogin) -> Response:
    staff = _pending(request, db, ws)
    assert ws is not None
    if staff.totp_secret_enc is None:
        return _see_other(str(request.url_for("staff_enrol")))
    return render(request, "staff/totp.html", desk=_desk(None), csrf=ws.csrf_token, error=None)


@router.post("/login/totp", name="staff_totp_post")
def totp(request: Request, db: DB, ws: PreLogin, code: Annotated[str, Form(max_length=12)]) -> Response:
    staff = _pending(request, db, ws)
    assert ws is not None
    key = f"totp:{staff.id}"
    if ratelimit.locked_until(db, key):
        _sessions(request).end(db, ws)
        response = _see_other(str(request.url_for("staff_login")))
        _sessions(request).clear_cookie(response)
        return response
    if not staff_accounts.check_totp(staff, code, _box(request)):
        ratelimit.failure(db, key, ratelimit.TOTP)
        audit.record(
            db,
            actor_type="staff",
            actor_id=staff.id,
            action="staff.totp_failed",
            ip=client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
        return render(
            request,
            "staff/totp.html",
            status_code=401,
            desk=_desk(None),
            csrf=ws.csrf_token,
            error="staff.totp.invalid",
        )
    ratelimit.success(db, key)
    return _complete_login(request, db, ws, staff)


# -- security keys (WebAuthn, SPEC D47) -----------------------------------------------------------


def _origin(request: Request) -> str:
    origin: str = request.app.state.settings.staff_origin
    return origin


def _key_page(
    request: Request, db: Session, ws: WebSession, staff: Staff, *, error: str | None, status: int = 200
) -> Response:
    options = passkeys.request_options(
        db, session_id=ws.id, kind="staff", owner_id=staff.id, origin=_origin(request)
    )
    return render(
        request,
        "staff/key.html",
        status_code=status,
        desk=_desk(None),
        csrf=ws.csrf_token,
        error=error,
        options=passkeys.options_json(options),
    )


@router.get("/login/key", name="staff_key", response_class=HTMLResponse)
def key_form(request: Request, db: DB, ws: PreLogin) -> Response:
    staff = _pending(request, db, ws)
    assert ws is not None
    if not passkeys.keys(db, "staff", staff.id):
        return _see_other(str(request.url_for("staff_totp")))
    return _key_page(request, db, ws, staff, error=None)


@router.post("/login/key", name="staff_key_post")
def key_login(
    request: Request,
    db: DB,
    ws: PreLogin,
    credential_id: Annotated[str, Form(max_length=1400)] = "",
    client_data: Annotated[str, Form(max_length=4000)] = "",
    authenticator_data: Annotated[str, Form(max_length=4000)] = "",
    signature: Annotated[str, Form(max_length=1000)] = "",
) -> Response:
    staff = _pending(request, db, ws)
    assert ws is not None
    key = f"totp:{staff.id}"  # one budget for both second factors
    if ratelimit.locked_until(db, key):
        _sessions(request).end(db, ws)
        response = _see_other(str(request.url_for("staff_login")))
        _sessions(request).clear_cookie(response)
        return response
    form = {
        "credential_id": credential_id,
        "client_data": client_data,
        "authenticator_data": authenticator_data,
        "signature": signature,
    }
    try:
        cred = passkeys.authenticate(
            db, session_id=ws.id, kind="staff", owner_id=staff.id, form=form, origin=_origin(request)
        )
    except RuleViolation as exc:
        ratelimit.failure(db, key, ratelimit.TOTP)
        audit.record(
            db,
            actor_type="staff",
            actor_id=staff.id,
            action="staff.key_failed",
            ip=client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
        return _key_page(request, db, ws, staff, error=exc.code, status=401)
    ratelimit.success(db, key)
    audit.record(
        db, actor_type="staff", actor_id=staff.id, action="staff.key_used", details={"key": str(cred.id)}
    )
    return _complete_login(request, db, ws, staff)


Me = Annotated[StaffContext, Depends(require(Perm.STAFF_HOME))]


def _keys_page(
    request: Request, db: Session, ctx: StaffContext, *, error: str | None = None, status: int = 200
) -> HTMLResponse:
    options = passkeys.creation_options(
        db,
        session_id=ctx.session.id,
        kind="staff",
        owner_id=ctx.staff.id,
        user_name=ctx.staff.username,
        display_name=ctx.staff.display_name,
        origin=_origin(request),
    )
    return _page(
        request,
        "staff/keys.html",
        ctx,
        status_code=status,
        keys=passkeys.keys(db, "staff", ctx.staff.id),
        options=passkeys.options_json(options),
        error=error,
    )


@router.get("/me/keys", name="staff_keys", response_class=HTMLResponse)
def my_keys(request: Request, db: DB, ctx: Me) -> HTMLResponse:
    return _keys_page(request, db, ctx)


@router.post("/me/keys", name="staff_key_add")
def key_add(
    request: Request,
    db: DB,
    ctx: Me,
    name: Annotated[str, Form(max_length=60)] = "",
    client_data: Annotated[str, Form(max_length=4000)] = "",
    attestation: Annotated[str, Form(max_length=8000)] = "",
) -> Response:
    try:
        passkeys.register(
            db,
            session_id=ctx.session.id,
            kind="staff",
            owner_id=ctx.staff.id,
            name=name,
            form={"client_data": client_data, "attestation": attestation},
            origin=_origin(request),
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return _keys_page(request, db, ctx, error=exc.code, status=400)
    return _see_other(str(request.url_for("staff_keys")))


@router.post("/me/keys/{key_id}/remove", name="staff_key_remove")
def key_remove(request: Request, db: DB, ctx: Me, key_id: uuid.UUID) -> Response:
    try:
        passkeys.remove(db, kind="staff", owner_id=ctx.staff.id, key_id=key_id, ip=client_ip(request))
    except RuleViolation:
        raise HTTPException(status_code=404) from None
    return _see_other(str(request.url_for("staff_keys")))


def _complete_login(request: Request, db: Session, ws: WebSession, staff: Staff) -> Response:
    _ws, token = _sessions(request).elevate(
        db, ws, subject_id=staff.id, auth_level=AuthLevel.MFA, ip=client_ip(request)
    )
    staff.last_login_at = utcnow()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff.id,
        action="staff.login",
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    response = _see_other(str(request.url_for("staff_home")))
    _sessions(request).set_cookie(response, token)
    response.set_cookie(  # the language chosen on My account
        LOCALE_COOKIE,
        staff.locale,
        path="/",
        max_age=ONE_YEAR,
        secure=request.app.state.settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )
    return response


@router.post("/logout", name="staff_logout")
def logout(
    request: Request, db: DB, ctx: Annotated[StaffContext, Depends(require(Perm.STAFF_HOME))]
) -> Response:
    _sessions(request).end(db, ctx.session)
    audit.record(db, actor_type="staff", actor_id=ctx.staff.id, action="staff.logout", ip=client_ip(request))
    response = _see_other(str(request.url_for("staff_login")))
    _sessions(request).clear_cookie(response)
    return response


# -- home ------------------------------------------------------------------------------


@router.get("/", name="staff_home", response_class=HTMLResponse)
def home(request: Request, ctx: Annotated[StaffContext, Depends(require(Perm.STAFF_HOME))]) -> HTMLResponse:
    return _page(request, "staff/home.html", ctx, Perm=Perm, staging=request.app.state.settings.staging)


# -- patients and restrictions -------------------------------------------------------------


@router.get("/patients/lookup", name="staff_patient_lookup", response_class=HTMLResponse)
def patient_lookup(
    request: Request,
    db: DB,
    ctx: Annotated[StaffContext, Depends(require(Perm.PATIENT_VIEW))],
    key: str = "",
    queued: bool = False,
) -> Response:
    key = key.strip()[:64]
    patient = patient_by_key(db, key) if key else None
    if patient is not None:
        return _see_other(str(request.url_for("staff_patient", patient_id=patient.id)))
    return _page(
        request,
        "staff/lookup.html",
        ctx,
        status_code=404 if key and not queued else 200,
        key=key,
        queued=queued,
        fetchable=bool(HOSPITAL_KEY_RE.fullmatch(key)) and not cnp.valid(key),
    )


HOSPITAL_KEY_RE = re.compile(r"[A-Za-z0-9._/-]{1,64}")


@router.post("/patients/fetch", name="staff_patient_fetch")
def patient_fetch(
    request: Request,
    db: DB,
    ctx: Annotated[StaffContext, Depends(require(Perm.PATIENT_VIEW))],
    key: Annotated[str, Form(max_length=64)],
) -> Response:
    """Ask the bridge to load (or refresh) a patient from PACS and HippoBridge."""
    key = key.strip()
    if not HOSPITAL_KEY_RE.fullmatch(key) or cnp.valid(key):  # a CNP is searched, never a key
        raise HTTPException(status_code=400)
    job, created = enqueue_once(db, JobType.CATALOG_REFRESH, {"hospital_key": key})
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="catalog.refresh_request",
        subject_type="hospital_key",
        subject_id=key,
        ip=client_ip(request),
        details={"job": str(job.id), "created": created},
    )
    target = request.url_for("staff_patient_lookup").include_query_params(key=key, queued=1)
    return _see_other(str(target))


@router.post("/patients/search", name="staff_patient_search")
def patient_search_start(
    request: Request,
    db: DB,
    ctx: Annotated[StaffContext, Depends(require(Perm.PATIENT_VIEW))],
    query: Annotated[str, Form(max_length=100)],
) -> Response:
    """Find a patient by Hipocrate id, CNP or name (SPEC D94). A known hospital key opens the
    patient; anything else is asked of HippoBridge through the bridge. The query goes in the
    POST body only, never in a URL or the audit log."""
    query = patient_search.normalise(query)
    known = patient_by_key(db, query) if query else None
    if known is not None:
        return _see_other(str(request.url_for("staff_patient", patient_id=known.id)))
    if len(query) < patient_search.MIN_QUERY:
        return _page(
            request,
            "staff/lookup.html",
            ctx,
            status_code=400,
            key="",
            queued=False,
            fetchable=False,
            too_short=True,
        )
    search = patient_search.start(db, request.app.state.settings, ctx.staff.id, query)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="patient.search",
        subject_type="patient_search",
        subject_id=search.id,
        ip=client_ip(request),
    )
    return _see_other(str(request.url_for("staff_patient_search_view", search_id=search.id)))


@router.get("/patients/search/{search_id}/events", name="staff_patient_search_events")
def patient_search_events(
    request: Request,
    db: DB,
    search_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.PATIENT_VIEW))],
) -> Response:
    """Live state of one's own search while it waits for HippoBridge (SPEC D96)."""
    search = db.get(PatientSearch, search_id)
    if search is None or search.staff_id != ctx.staff.id:
        raise HTTPException(status_code=404)
    staff_id = ctx.staff.id
    session_factory = request.app.state.db

    def read() -> dict[str, object] | None:
        with session_factory() as session:
            return live.search_state(session, search_id, staff_id)

    return sse.stream(request, read)


@router.get("/patients/search/{search_id}", name="staff_patient_search_view", response_class=HTMLResponse)
def patient_search_view(
    request: Request,
    db: DB,
    search_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.PATIENT_VIEW))],
) -> HTMLResponse:
    search = db.get(PatientSearch, search_id)
    if search is None or search.staff_id != ctx.staff.id:  # one's own searches only
        raise HTTPException(status_code=404)
    keys = [str(c.get("hospital_key", "")) for c in search.candidates]
    known = known_keys(db, keys)
    return _page(request, "staff/patient_search.html", ctx, search=search, known=known)


def _patient_or_404(db: Session, patient_id: uuid.UUID) -> Patient:
    patient = db.get(Patient, patient_id)
    if patient is None:
        raise HTTPException(status_code=404)
    return patient


def _patient_page(
    request: Request,
    db: Session,
    ctx: StaffContext,
    patient: Patient,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    grants = list(db.scalars(select(AccessGrant).where(AccessGrant.patient_id == patient.id)))
    found = restrictions.for_patient(db, patient.id)
    issued = ticket_service.for_patient(db, patient.id)
    ids = {i for r in found for i in (r.created_by, r.lift_requested_by, r.lifted_by) if i is not None}
    ids |= {t.issued_by for t in issued}
    names = {s.id: s.display_name for s in db.scalars(select(Staff).where(Staff.id.in_(ids)))} if ids else {}
    requesters = _requesters(db, patient.id)
    today = local_date(utcnow(), request.app.state.settings.timezone)
    return _page(
        request,
        "staff/patient.html",
        ctx,
        status_code=status_code,
        patient=patient,
        restrictions=found,
        tickets=issued,
        grants=grants,
        staff_names=names,
        requesters=requesters,
        age=age_on(patient.birth_date, today),
        error=error,
        Perm=Perm,
    )


def _requesters(db: Session, patient_id: uuid.UUID) -> dict[uuid.UUID, str]:
    """Accounts holding (or having held) a grant for this patient: the ones a restriction can name."""
    stmt = (
        select(Requester.id, Requester.display_name)
        .join(AccessGrant, AccessGrant.requester_id == Requester.id)
        .where(AccessGrant.patient_id == patient_id)
        .distinct()
    )
    return {rid: name for rid, name in db.execute(stmt)}


@router.get("/patients/{patient_id}", name="staff_patient", response_class=HTMLResponse)
def patient_view(
    request: Request,
    db: DB,
    patient_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.PATIENT_VIEW))],
) -> HTMLResponse:
    patient = _patient_or_404(db, patient_id)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="patient.view",
        subject_type="patient",
        subject_id=patient.id,
        ip=client_ip(request),
    )
    return _patient_page(request, db, ctx, patient)


@router.post("/patients/{patient_id}/restrictions", name="staff_restriction_place")
def restriction_place(
    request: Request,
    db: DB,
    patient_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.RESTRICTION_PLACE))],
    person_name: Annotated[str, Form(max_length=200)],
    person_relation: Annotated[str, Form(max_length=40)],
    reason: Annotated[str, Form(max_length=2000)],
    document_ref: Annotated[str, Form(max_length=200)],
    requester_id: Annotated[str, Form(max_length=40)] = "",
) -> Response:
    patient = _patient_or_404(db, patient_id)
    linked: uuid.UUID | None = None
    if requester_id:
        try:
            linked = uuid.UUID(requester_id)
        except ValueError:
            linked = None
        if linked not in _requesters(db, patient.id):
            return _patient_page(
                request, db, ctx, patient, error="restriction.unknown_requester", status_code=400
            )
    try:
        restrictions.place(
            db,
            patient=patient,
            person_name=person_name,
            person_relation=person_relation,
            requester_id=linked,
            reason=reason,
            document_ref=document_ref,
            staff_id=ctx.staff.id,
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return _patient_page(request, db, ctx, patient, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_patient", patient_id=patient.id)))


# -- tickets (SPEC § 4.1, method T) ------------------------------------------------------------


def _ticket_form_page(
    request: Request,
    db: Session,
    ctx: StaffContext,
    patient: Patient,
    form: dict[str, object],
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    today = local_date(utcnow(), request.app.state.settings.timezone)
    return _page(
        request,
        "staff/ticket_new.html",
        ctx,
        status_code=status_code,
        patient=patient,
        age=age_on(patient.birth_date, today),
        studies=ticket_service.ticketable_studies(db, patient.id),
        restrictions=restrictions.for_patient(db, patient.id),
        relations=[str(r) for r in ticket_service.TICKET_RELATIONS],
        documents=ticket_service.ID_DOCUMENTS,
        desks=ticket_service.DESKS,
        form=form,
        error=error,
        Perm=Perm,
    )


@router.get("/patients/{patient_id}/tickets/new", name="staff_ticket_new", response_class=HTMLResponse)
def ticket_new(
    request: Request,
    db: DB,
    patient_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.TICKET_ISSUE))],
) -> HTMLResponse:
    patient = _patient_or_404(db, patient_id)
    studies = ticket_service.ticketable_studies(db, patient.id)
    latest = studies[0].study_date if studies else None
    today = local_date(utcnow(), request.app.state.settings.timezone)
    form: dict[str, object] = {
        "accessions": {s.accession for s in studies if s.study_date == latest},
        "receiver_name": "",
        "relation": Relation.SELF if age_on(patient.birth_date, today) >= 18 else Relation.PARENT,
        "id_document": "id_card",
        "id_last4": "",
        "phone": "",
        "locale": "ro",
        "desk": "radiology",
        "paper": "80mm",
        "scope": "visit",
        "decision_ref": "",
        "valid_until": "",
    }
    return _ticket_form_page(request, db, ctx, patient, form)


@router.post("/patients/{patient_id}/tickets", name="staff_ticket_issue")
def ticket_issue(
    request: Request,
    db: DB,
    patient_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.TICKET_ISSUE))],
    receiver_name: Annotated[str, Form(max_length=200)],
    relation: Annotated[str, Form(max_length=16)],
    id_document: Annotated[str, Form(max_length=16)],
    id_last4: Annotated[str, Form(max_length=4)],
    phone: Annotated[str, Form(max_length=32)],
    locale: Annotated[str, Form(max_length=2)] = "ro",
    desk: Annotated[str, Form(max_length=16)] = "radiology",
    paper: Annotated[str, Form(max_length=8)] = "80mm",
    accession: Annotated[list[str], Form()] = [],  # noqa: B006  (FastAPI form default)
    scope: Annotated[str, Form(max_length=8)] = "visit",
    decision_ref: Annotated[str, Form(max_length=200)] = "",
    valid_until: Annotated[date | None, Form()] = None,
    check_id: Annotated[str, Form(max_length=1)] = "",
    check_relation: Annotated[str, Form(max_length=1)] = "",
    check_restriction: Annotated[str, Form(max_length=1)] = "",
    check_phone: Annotated[str, Form(max_length=1)] = "",
) -> HTMLResponse:
    patient = _patient_or_404(db, patient_id)
    settings = request.app.state.settings
    form: dict[str, object] = {
        "accessions": set(accession[:50]),
        "receiver_name": receiver_name,
        "relation": relation,
        "id_document": id_document,
        "id_last4": id_last4,
        "phone": phone,
        "locale": languages.resolve(locale),
        "desk": desk,
        "paper": paper if paper in ("80mm", "a5") else "80mm",
        "scope": scope,
        "decision_ref": decision_ref,
        "valid_until": valid_until.isoformat() if valid_until else "",
    }

    def again(code: str) -> HTMLResponse:
        return _ticket_form_page(request, db, ctx, patient, form, error=code, status_code=400)

    if not (check_id and check_relation and check_restriction and check_phone):
        return again("ticket.checks_required")
    if scope == "window" and not ctx.can(Perm.IDENTITY_DESK):
        raise HTTPException(status_code=403)
    ends = (
        datetime.combine(valid_until, time(23, 59), ZoneInfo(settings.timezone))
        if valid_until is not None and scope == "window"
        else None
    )
    number = normalise_phone(phone, settings.sms_allowed_prefixes)
    if number is None:
        return again("ticket.bad_phone")
    try:
        ticket, code = ticket_service.issue(
            db,
            key=ticket_key(settings.ticket_key.get_secret_value()),
            patient=patient,
            accessions=accession[:50],
            desk=desk,
            receiver_name=receiver_name,
            relation=relation,
            id_document=id_document,
            id_last4=id_last4,
            phone=number,
            locale=str(form["locale"]),
            staff_id=ctx.staff.id,
            valid_days=settings.ticket_valid_days,
            tz=settings.timezone,
            scope=scope,
            valid_until=ends,
            decision_ref=decision_ref,
        )
    except RuleViolation as exc:
        return again(exc.code)
    return _ticket_print(request, ctx, patient, ticket, code, str(form["paper"]))


def _ticket_print(
    request: Request, ctx: StaffContext, patient: Patient, ticket: Ticket, code: str, paper: str
) -> HTMLResponse:
    """The only time the code is shown. The QR opens the site with the code in the fragment."""
    settings = request.app.state.settings
    tz = settings.timezone

    def t(key: str, **params: object) -> str:
        token = current_locale.set(ticket.locale)
        try:
            return gettext(key, **params)
        finally:
            current_locale.reset(token)

    visit = ticket_service.visit_date(ticket)
    origin = settings.public_origin.rstrip("/")
    return _page(
        request,
        "staff/ticket_print.html",
        ctx,
        patient=patient,
        ticket=ticket,
        code_groups=format_code(code).split("-"),
        qr=_qr_data_uri(f"{origin}/#{code}"),
        site=origin.split("://", 1)[-1],
        until=local_date(ticket.expires_at, tz).strftime("%d.%m.%Y"),
        visit_date=visit.strftime("%d.%m.%Y") if visit else "",
        short_name=short_name(patient.display_name),
        paper=paper,
        t=t,
    )


@router.post("/grants/{grant_id}/revoke", name="staff_grant_revoke")
def grant_revoke(
    request: Request,
    db: DB,
    grant_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.IDENTITY_DESK))],
    reason: Annotated[str, Form(max_length=200)] = "",
) -> Response:
    """End a grant at the desk: the decision ended, the relationship was wrong, the holder
    asks. A restriction is the tool for a barred person (it also blocks new grants)."""
    grant = db.get(AccessGrant, grant_id, with_for_update=True)
    if grant is None:
        raise HTTPException(status_code=404)
    patient = _patient_or_404(db, grant.patient_id)
    text = " ".join(reason.split())
    if grant.status == GrantStatus.REVOKED:
        return _patient_page(request, db, ctx, patient, error="grant.already_revoked", status_code=400)
    if len(text) < 5:
        return _patient_page(request, db, ctx, patient, error="grant.reason_required", status_code=400)
    grant_service.revoke_grant(db, grant, reason=text, actor_type="staff", actor_id=ctx.staff.id)
    return _see_other(str(request.url_for("staff_patient", patient_id=patient.id)))


@router.post("/tickets/{ticket_id}/revoke", name="staff_ticket_revoke")
def ticket_revoke(
    request: Request,
    db: DB,
    ticket_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.TICKET_ISSUE))],
) -> Response:
    ticket = db.get(Ticket, ticket_id, with_for_update=True)
    if ticket is None:
        raise HTTPException(status_code=404)
    patient = _patient_or_404(db, ticket.patient_id)
    try:
        ticket_service.revoke(db, ticket, staff_id=ctx.staff.id, ip=client_ip(request))
    except RuleViolation as exc:
        return _patient_page(request, db, ctx, patient, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_patient", patient_id=patient.id)))


def _restriction_or_404(db: Session, restriction_id: uuid.UUID) -> Restriction:
    r = db.get(Restriction, restriction_id, with_for_update=True)
    if r is None:
        raise HTTPException(status_code=404)
    return r


@router.get("/restrictions", name="staff_restrictions", response_class=HTMLResponse)
def restriction_queue(
    request: Request,
    db: DB,
    ctx: Annotated[StaffContext, Depends(require(Perm.RESTRICTION_VIEW))],
    error: str | None = None,
) -> HTMLResponse:
    pending = restrictions.pending_lifts(db)
    patients = {
        p.id: p for p in db.scalars(select(Patient).where(Patient.id.in_({r.patient_id for r in pending})))
    }
    return _page(
        request,
        "staff/restrictions.html",
        ctx,
        pending=pending,
        patients=patients,
        error=error if error in _QUEUE_ERRORS else None,
        Perm=Perm,
    )


_QUEUE_ERRORS = {
    "restriction.same_person",
    "restriction.already_lifted",
    "restriction.no_lift_request",
    "staff.totp.invalid",
}


@router.post("/restrictions/{restriction_id}/lift-request", name="staff_restriction_lift_request")
def restriction_lift_request(
    request: Request,
    db: DB,
    restriction_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.RESTRICTION_LIFT_REQUEST))],
    reason: Annotated[str, Form(max_length=2000)],
) -> Response:
    r = _restriction_or_404(db, restriction_id)
    patient = _patient_or_404(db, r.patient_id)
    try:
        restrictions.request_lift(db, r, reason=reason, staff_id=ctx.staff.id, ip=client_ip(request))
    except RuleViolation as exc:
        return _patient_page(request, db, ctx, patient, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_patient", patient_id=r.patient_id)))


@router.post("/restrictions/{restriction_id}/lift-approve", name="staff_restriction_lift_approve")
def restriction_lift_approve(
    request: Request,
    db: DB,
    restriction_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.RESTRICTION_LIFT_APPROVE))],
    code: Annotated[str, Form(max_length=12)],
) -> Response:
    r = _restriction_or_404(db, restriction_id)
    queue = str(request.url_for("staff_restrictions"))
    # Approvals need a fresh second factor (SECURITY § 4: re-authentication before approvals).
    if not staff_accounts.check_totp(ctx.staff, code, _box(request)):
        ratelimit.failure(db, f"totp:{ctx.staff.id}", ratelimit.TOTP)
        return _see_other(queue + "?error=staff.totp.invalid")
    try:
        restrictions.approve_lift(db, r, staff_id=ctx.staff.id, ip=client_ip(request))
    except RuleViolation as exc:
        return _see_other(queue + f"?error={exc.code}")
    return _see_other(queue)


# -- administration and audit -------------------------------------------------------------


@router.get("/audit", name="staff_audit", response_class=HTMLResponse)
def audit_view(
    request: Request, db: DB, ctx: Annotated[StaffContext, Depends(require(Perm.AUDIT_READ))]
) -> HTMLResponse:
    result = audit.verify(db)
    recent = list(db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(50)))
    names = _audit_names(db, recent)
    return _page(request, "staff/audit.html", ctx, result=result, recent=recent, names=names)


def _audit_names(db: Session, entries: list[AuditLog]) -> dict[tuple[str, str], str]:
    """Readable names for the actors and subjects of audit entries, keyed by (type, id). The
    log itself keeps identifiers only; names are looked up for display (one query per type)."""
    wanted: dict[str, dict[uuid.UUID, str]] = {}  # kind -> id -> the id as written in the log
    for e in entries:
        for kind, raw in ((e.actor_type, e.actor_id), (e.subject_type, e.subject_id)):
            if kind and raw:
                try:
                    wanted.setdefault(kind, {})[uuid.UUID(raw)] = raw
                except ValueError:
                    continue
    names: dict[tuple[str, str], str] = {}
    for kind, model in (
        ("staff", Staff),
        ("requester", Requester),
        ("patient", Patient),
        ("provider", ProviderUser),
        ("provider_user", ProviderUser),
    ):
        if ids := wanted.get(kind):
            for row_id, name in db.execute(select(model.id, model.display_name).where(model.id.in_(ids))):
                names[(kind, ids[row_id])] = name
    if ids := wanted.get("provider_institution"):
        for row_id, name in db.execute(
            select(ProviderInstitution.id, ProviderInstitution.name).where(ProviderInstitution.id.in_(ids))
        ):
            names[("provider_institution", ids[row_id])] = name
    if ids := wanted.get("study"):
        for row_id, accession, description in db.execute(
            select(Study.id, Study.accession, Study.description).where(Study.id.in_(ids))
        ):
            names[("study", ids[row_id])] = " · ".join(x for x in (accession, description) if x)
    return names
