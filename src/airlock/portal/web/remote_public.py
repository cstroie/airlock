"""Public site, method R (SPEC § 4.1, 4.2): an account without a ticket, full access by
documents sent from home, and recovery by documents when the phone is lost.

Phone check (both entries): phone + proof of work → SMS → the confirmed phone waits in
the session (level ``phone``) for the next step: a new account, or a recovery request.
"""

from __future__ import annotations

import time
import uuid
from datetime import date
from typing import Annotated

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from airlock.portal import ratelimit
from airlock.portal.access.deps import RequesterContext, client_ip
from airlock.portal.database import DB
from airlock.portal.models import IdentitySubmission, Relation, WebSession
from airlock.portal.services import otp, remote, requesters
from airlock.portal.services.codes import mask_phone, normalise_phone, pow_challenge, pow_ok
from airlock.portal.services.errors import RuleViolation
from airlock.portal.sessions import AuthLevel
from airlock.portal.templating import render
from airlock.portal.web.public import (
    TICKET_PER_IP,
    Account,
    CodeCells,
    PreLogin,
    _complete_login,
    _ensure_session,
    _joined,
    _key,
    _locale,
    _message,
    _see_other,
    _sessions,
    _settings,
    _who,
)

router = APIRouter()
PURPOSES = {"account": "register", "recovery": "recoverdoc"}
Files = Annotated[list[UploadFile] | None, File()]


# -- phone check -----------------------------------------------------------------------------------


def _phone_page(
    request: Request,
    db: Session,
    ws: WebSession | None,
    goal: str,
    *,
    error: str | None = None,
    status_code: int = 200,
    phone: str = "",
) -> Response:
    ws, token = _ensure_session(request, db, ws)
    settings = _settings(request)
    challenge = (
        pow_challenge(_key(request), ws.id, ws.pow_seq, settings.pow_bits, int(time.time()))
        if settings.pow_bits
        else ""
    )
    response = render(
        request,
        "register.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        pow=challenge,
        goal=goal,
        phone=phone,
        error=error,
        who=None,
    )
    if token:
        _sessions(request).set_cookie(response, token)
    return response


@router.get("/register", name="register", response_class=HTMLResponse)
def register_form(request: Request, db: DB, ws: PreLogin, goal: str = "account") -> Response:
    if ws is not None and ws.auth_level == AuthLevel.MFA:
        return _see_other(str(request.url_for("access_new")))
    return _phone_page(request, db, ws, goal if goal in PURPOSES else "account")


@router.post("/register", name="register_post")
def register(
    request: Request,
    db: DB,
    ws: PreLogin,
    phone: Annotated[str, Form(max_length=32)],
    goal: Annotated[str, Form(max_length=16)] = "account",
    pow_value: Annotated[str, Form(alias="pow", max_length=128)] = "",
    pow_nonce: Annotated[str, Form(max_length=32)] = "",
    website: Annotated[str, Form(max_length=200)] = "",
) -> Response:
    assert ws is not None
    goal = goal if goal in PURPOSES else "account"
    settings = _settings(request)
    proof = not settings.pow_bits or pow_ok(
        _key(request), ws.id, ws.pow_seq, pow_value, pow_nonce, now=int(time.time())
    )
    ws.pow_seq += 1
    if website or not proof:
        return _phone_page(request, db, ws, goal, error="ticket.check_failed", status_code=400, phone=phone)
    if not ratelimit.hit(db, f"register-ip:{client_ip(request) or '-'}", TICKET_PER_IP):
        return _phone_page(request, db, ws, goal, error="ticket.too_many", status_code=429, phone=phone)
    number = normalise_phone(phone, settings.sms_allowed_prefixes)
    if number is None:
        return _phone_page(request, db, ws, goal, error="ticket.bad_phone", status_code=400, phone=phone)
    try:
        challenge = otp.send(
            db,
            purpose=PURPOSES[goal],
            subject_key=f"register:{number}",
            phone=number,
            locale=_locale(request),
            settings=settings,
        )
    except RuleViolation as exc:
        return _phone_page(request, db, ws, goal, error=exc.code, status_code=429, phone=phone)
    ws.pending_phone, ws.otp_challenge_id = number, challenge.id
    return _see_other(str(request.url_for("register_sms", goal=goal)))


def _sms_page(
    request: Request, db: Session, ws: WebSession, goal: str, error: str | None = None, status_code: int = 200
) -> HTMLResponse:
    return render(
        request,
        "register_sms.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        error=error,
        goal=goal,
        phone=mask_phone(ws.pending_phone or ""),
        wait=otp.resend_wait(db, ws.otp_challenge_id),
        who=None,
    )


def _waiting(ws: WebSession | None, goal: str) -> bool:
    return (
        ws is not None
        and ws.auth_level == AuthLevel.NONE
        and ws.pending_phone is not None
        and goal in PURPOSES
    )


@router.get("/register/{goal}/sms", name="register_sms", response_class=HTMLResponse)
def register_sms_form(request: Request, db: DB, ws: PreLogin, goal: str) -> Response:
    if not _waiting(ws, goal) or ws is None:
        return _see_other(str(request.url_for("home")))
    return _sms_page(request, db, ws, goal)


@router.post("/register/{goal}/sms", name="register_sms_post")
def register_sms(request: Request, db: DB, ws: PreLogin, goal: str, code: CodeCells) -> Response:
    if not _waiting(ws, goal) or ws is None or ws.pending_phone is None:
        return _see_other(str(request.url_for("home")))
    if not otp.check(db, ws.otp_challenge_id, _joined(code), purpose=PURPOSES[goal]):
        return _sms_page(request, db, ws, goal, "sms.invalid", 400)
    _ws, token = _sessions(request).elevate(
        db,
        ws,
        subject_id=None,
        auth_level=AuthLevel.PHONE,
        ip=client_ip(request),
        pending_phone=ws.pending_phone,
    )
    target = "register_account" if goal == "account" else "recover_documents"
    response = _see_other(str(request.url_for(target)))
    _sessions(request).set_cookie(response, token)
    return response


@router.post("/register/{goal}/sms/resend", name="register_sms_resend")
def register_sms_resend(request: Request, db: DB, ws: PreLogin, goal: str) -> Response:
    if not _waiting(ws, goal) or ws is None or ws.pending_phone is None:
        return _see_other(str(request.url_for("home")))
    if otp.resend_wait(db, ws.otp_challenge_id) == 0:
        try:
            challenge = otp.send(
                db,
                purpose=PURPOSES[goal],
                subject_key=f"register:{ws.pending_phone}",
                phone=ws.pending_phone,
                locale=_locale(request),
                settings=_settings(request),
            )
        except RuleViolation as exc:
            return _sms_page(request, db, ws, goal, exc.code, 429)
        ws.otp_challenge_id = challenge.id
    return _see_other(str(request.url_for("register_sms", goal=goal)))


def _confirmed_phone(ws: WebSession | None) -> str | None:
    if ws is None or ws.auth_level != AuthLevel.PHONE or ws.pending_ticket_id is not None:
        return None
    return ws.pending_phone


# -- a new account without a ticket ------------------------------------------------------------------


def _new_account_page(
    request: Request,
    db: Session,
    ws: WebSession,
    phone: str,
    *,
    form: dict[str, str] | None = None,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    return render(
        request,
        "register_account.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        error=error,
        phone=mask_phone(phone),
        taken=requesters.by_phone(db, phone) is not None,
        form=form or {"name": "", "email": ""},
        who=None,
    )


@router.get("/register/account", name="register_account", response_class=HTMLResponse)
def register_account_form(request: Request, db: DB, ws: PreLogin) -> Response:
    phone = _confirmed_phone(ws)
    if phone is None or ws is None:
        return _see_other(str(request.url_for("register")))
    return _new_account_page(request, db, ws, phone)


@router.post("/register/account", name="register_account_post")
def register_account(
    request: Request,
    db: DB,
    ws: PreLogin,
    name: Annotated[str, Form(max_length=200)],
    password: Annotated[str, Form(max_length=256)],
    confirm: Annotated[str, Form(max_length=256)],
    email: Annotated[str, Form(max_length=254)] = "",
) -> Response:
    phone = _confirmed_phone(ws)
    if phone is None or ws is None:
        return _see_other(str(request.url_for("register")))
    form = {"name": name, "email": email}
    if requesters.by_phone(db, phone) is not None:
        return _new_account_page(request, db, ws, phone, error="account.phone_taken", status_code=400)
    if password != confirm:
        return _new_account_page(
            request, db, ws, phone, form=form, error="password.mismatch", status_code=400
        )
    try:
        account = requesters.create(
            db,
            display_name=name,
            phone=phone,
            email=email,
            password=password,
            locale=_locale(request),
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return _new_account_page(request, db, ws, phone, form=form, error=exc.code, status_code=400)
    response = _complete_login(request, db, ws, account)
    response.headers["location"] = str(request.url_for("access_new"))
    return response


# -- recovery by documents (lost phone) --------------------------------------------------------------


def _recovery_page(
    request: Request,
    ws: WebSession,
    phone: str,
    *,
    form: dict[str, str] | None = None,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    return render(
        request,
        "recover_documents.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        error=error,
        phone=mask_phone(phone),
        form=form or {"name": "", "old_phone": ""},
        max_mb=_settings(request).document_max_bytes // (1024 * 1024),
        who=None,
    )


async def _uploads(files: list[UploadFile] | None, kinds: list[str], limit: int) -> list[remote.Upload]:
    out = []
    for f, kind in zip(files or [], kinds, strict=False):
        data = await f.read(limit + 1)
        if data:
            out.append(remote.Upload(kind=kind, data=data))
    return out


@router.get("/recover/documents", name="recover_documents", response_class=HTMLResponse)
def recover_documents_form(request: Request, ws: PreLogin) -> Response:
    phone = _confirmed_phone(ws)
    if phone is None or ws is None:
        return _see_other(str(request.url_for("register", goal="recovery")))
    return _recovery_page(request, ws, phone)


@router.post("/recover/documents", name="recover_documents_post")
async def recover_documents(
    request: Request,
    db: DB,
    ws: PreLogin,
    name: Annotated[str, Form(max_length=200)],
    old_phone: Annotated[str, Form(max_length=32)],
    document: Files = None,
) -> Response:
    phone = _confirmed_phone(ws)
    if phone is None or ws is None:
        return _see_other(str(request.url_for("register", goal="recovery")))
    settings = _settings(request)
    form = {"name": name, "old_phone": old_phone}
    old = normalise_phone(old_phone, settings.sms_allowed_prefixes)
    if old is None:
        return _recovery_page(request, ws, phone, form=form, error="ticket.bad_phone", status_code=400)
    files = await _uploads(document, ["id_card", "other"], settings.document_max_bytes)
    try:
        remote.submit_recovery(
            db,
            sender_name=name,
            old_phone=old,
            new_phone=phone,
            files=files,
            settings=settings,
            locale=_locale(request),
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return _recovery_page(request, ws, phone, form=form, error=exc.code, status_code=400)
    _sessions(request).end(db, ws)
    response = _message(request, "remote.recovery_sent.title", "remote.recovery_sent.text", 200)
    _sessions(request).clear_cookie(response)
    return response


# -- full access by documents (signed in) --------------------------------------------------------------


def _access_page(
    request: Request,
    db: Session,
    ctx: RequesterContext,
    *,
    form: dict[str, str] | None = None,
    error: str | None = None,
    status_code: int = 200,
    sent: bool = False,
) -> HTMLResponse:
    return render(
        request,
        "access_new.html",
        sent=sent,
        status_code=status_code,
        relations=[str(r) for r in remote.REMOTE_RELATIONS],
        submissions=remote.for_requester(db, ctx.requester.id),
        form=form
        or {
            "relation": "parent",
            "patient_key": "",
            "patient_name": "",
            "birth_date": "",
            "decision_ref": "",
        },
        max_mb=_settings(request).document_max_bytes // (1024 * 1024),
        error=error,
        who=_who(ctx),
    )


@router.get("/access", name="access_new", response_class=HTMLResponse)
def access_form(request: Request, db: DB, ctx: Account, sent: int = 0) -> HTMLResponse:
    return _access_page(request, db, ctx, sent=bool(sent))


@router.post("/access", name="access_submit")
async def access_submit(
    request: Request,
    db: DB,
    ctx: Account,
    relation: Annotated[str, Form(max_length=16)],
    patient_key: Annotated[str, Form(max_length=64)],
    patient_name: Annotated[str, Form(max_length=200)],
    birth_date: Annotated[date, Form()],
    decision_ref: Annotated[str, Form(max_length=200)] = "",
    decision_until: Annotated[date | None, Form()] = None,
    note: Annotated[str, Form(max_length=2000)] = "",
    id_card: Files = None,
    proof: Files = None,
) -> Response:
    settings = _settings(request)
    form = {
        "relation": relation,
        "patient_key": patient_key,
        "patient_name": patient_name,
        "birth_date": birth_date.isoformat(),
        "decision_ref": decision_ref,
    }
    proof_kind = "decision" if " ".join(decision_ref.split()) else "birth_certificate"
    files = await _uploads(id_card, ["id_card"], settings.document_max_bytes)
    if relation != Relation.SELF:
        files += await _uploads(proof, [proof_kind] * 3, settings.document_max_bytes)
    try:
        remote.submit_access(
            db,
            requester=ctx.requester,
            relation=relation,
            patient_key=patient_key,
            patient_name=patient_name,
            patient_birth_date=birth_date,
            decision_ref=decision_ref,
            decision_until=decision_until,
            note=note,
            files=files,
            settings=settings,
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return _access_page(request, db, ctx, form=form, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("access_new")) + "?sent=1")


@router.post("/access/{submission_id}/withdraw", name="access_withdraw")
def access_withdraw(request: Request, db: DB, ctx: Account, submission_id: uuid.UUID) -> Response:
    sub = db.get(IdentitySubmission, submission_id, with_for_update=True)
    if sub is None or sub.requester_id != ctx.requester.id:
        return _see_other(str(request.url_for("access_new")))
    try:
        remote.withdraw(db, sub, ctx.requester, ip=client_ip(request))
    except RuleViolation as exc:
        return _access_page(request, db, ctx, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("access_new")))
