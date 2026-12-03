"""Back-office: requester accounts at the desk (SPEC § 4.2). Find an account by phone,
see its grants, and issue a recovery code after checking the holder's ID in person."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.config import LOCALES
from airlock.portal import audit
from airlock.portal.access.deps import StaffContext, client_ip, require
from airlock.portal.access.permissions import Perm
from airlock.portal.access.policy import local_date
from airlock.portal.database import DB
from airlock.portal.i18n import current_locale, gettext
from airlock.portal.models import AccessGrant, Patient, Requester
from airlock.portal.services import recovery
from airlock.portal.services.codes import format_code, mask_phone, normalise_phone, ticket_key
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.tickets import ID_DOCUMENTS
from airlock.portal.web.staff import _page, _qr_data_uri, _see_other

router = APIRouter()
Desk = Annotated[StaffContext, Depends(require(Perm.IDENTITY_DESK))]


def _account_page(
    request: Request,
    db: Session,
    ctx: StaffContext,
    account: Requester,
    *,
    form: dict[str, str] | None = None,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    rows = db.execute(
        select(AccessGrant, Patient)
        .join(Patient, Patient.id == AccessGrant.patient_id)
        .where(AccessGrant.requester_id == account.id)
        .order_by(AccessGrant.created_at.desc())
    ).all()
    return _page(
        request,
        "staff/account.html",
        ctx,
        status_code=status_code,
        account=account,
        phone=mask_phone(account.phone_e164) if account.phone_e164 else None,
        grants=rows,
        recoveries=recovery.for_requester(db, account.id),
        documents=ID_DOCUMENTS,
        locales=LOCALES,
        form=form or {"phone": "", "id_document": "id_card", "id_last4": "", "paper": "80mm"},
        error=error,
    )


def _account(db: Session, account_id: uuid.UUID) -> Requester:
    account = db.get(Requester, account_id)
    if account is None:
        raise HTTPException(status_code=404)
    return account


@router.get("/accounts", name="staff_accounts", response_class=HTMLResponse)
def lookup(request: Request, db: DB, ctx: Desk, phone: str = "") -> Response:
    error = None
    found = None
    if phone:
        number = normalise_phone(phone, request.app.state.settings.sms_allowed_prefixes)
        if number is None:
            error = "ticket.bad_phone"
        else:
            found = db.scalar(select(Requester).where(Requester.phone_e164 == number))
            audit.record(
                db,
                actor_type="staff",
                actor_id=ctx.staff.id,
                action="account.lookup",
                ip=client_ip(request),
                details={"phone": mask_phone(number), "found": found is not None},
            )
            if found is None:
                error = "account.not_found"
    if found is not None:
        return _see_other(str(request.url_for("staff_account", account_id=found.id)))
    return _page(
        request,
        "staff/accounts.html",
        ctx,
        status_code=400 if error else 200,
        phone=phone,
        error=error,
    )


@router.get("/accounts/{account_id}", name="staff_account", response_class=HTMLResponse)
def account_view(request: Request, db: DB, account_id: uuid.UUID, ctx: Desk) -> HTMLResponse:
    account = _account(db, account_id)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="account.view",
        subject_type="requester",
        subject_id=account.id,
        ip=client_ip(request),
    )
    return _account_page(request, db, ctx, account)


@router.post("/accounts/{account_id}/recovery", name="staff_recovery_issue")
def recovery_issue(
    request: Request,
    db: DB,
    account_id: uuid.UUID,
    ctx: Desk,
    phone: Annotated[str, Form(max_length=32)],
    id_document: Annotated[str, Form(max_length=16)],
    id_last4: Annotated[str, Form(max_length=4)],
    locale: Annotated[str, Form(max_length=2)] = "ro",
    paper: Annotated[str, Form(max_length=8)] = "80mm",
    check_id: Annotated[str, Form(max_length=1)] = "",
    check_phone: Annotated[str, Form(max_length=1)] = "",
) -> HTMLResponse:
    account = _account(db, account_id)
    settings = request.app.state.settings
    form = {"phone": phone, "id_document": id_document, "id_last4": id_last4, "paper": paper}

    def again(code: str) -> HTMLResponse:
        return _account_page(request, db, ctx, account, form=form, error=code, status_code=400)

    if not (check_id and check_phone):
        return again("ticket.checks_required")
    number = normalise_phone(phone, settings.sms_allowed_prefixes)
    if number is None:
        return again("ticket.bad_phone")
    try:
        rec, code = recovery.issue(
            db,
            key=ticket_key(settings.ticket_key.get_secret_value()),
            requester=account,
            phone=number,
            id_document=id_document,
            id_last4=id_last4,
            staff_id=ctx.staff.id,
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return again(exc.code)
    lang = locale if locale in LOCALES else account.locale

    def t(key: str, **params: object) -> str:
        token = current_locale.set(lang)
        try:
            return gettext(key, **params)
        finally:
            current_locale.reset(token)

    origin = settings.public_origin.rstrip("/")
    return _page(
        request,
        "staff/recovery_print.html",
        ctx,
        account=account,
        rec=rec,
        lang=lang,
        code_groups=format_code(code).split("-"),
        qr=_qr_data_uri(f"{origin}/#{code}"),
        site=origin.split("://", 1)[-1],
        until=local_date(rec.expires_at, settings.timezone).strftime("%d.%m.%Y"),
        phone=mask_phone(number),
        paper=paper if paper in ("80mm", "a5") else "80mm",
        t=t,
    )
