"""Provider registry on the staff site (``provider.admin``, M7a): institutions and their users.
A new or reset user's one-time password is shown once, to be handed over by phone."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from airlock.portal.access.deps import StaffContext, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.models import ProviderInstitution, ProviderUser
from airlock.portal.services import providers
from airlock.portal.services.errors import RuleViolation
from airlock.portal.web.staff_release import _page, _see_other

router = APIRouter()
Admin = Annotated[StaffContext, Depends(require(Perm.PROVIDER_ADMIN))]


def _institution(db: Session, institution_id: uuid.UUID) -> ProviderInstitution:
    inst = db.get(ProviderInstitution, institution_id)
    if inst is None:
        raise HTTPException(status_code=404)
    return inst


def _user(db: Session, user_id: uuid.UUID) -> ProviderUser:
    user = db.get(ProviderUser, user_id)
    if user is None:
        raise HTTPException(status_code=404)
    return user


def _list(
    request: Request, db: Session, ctx: StaffContext, *, error: str | None = None, status_code: int = 200
) -> HTMLResponse:
    return _page(
        request,
        "staff/providers.html",
        ctx,
        status_code=status_code,
        rows=providers.institutions(db),
        error=error,
    )


def _one(
    request: Request,
    db: Session,
    ctx: StaffContext,
    inst: ProviderInstitution,
    *,
    error: str | None = None,
    issued: tuple[ProviderUser, str] | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    response = _page(
        request, "staff/provider.html", ctx, status_code=status_code, inst=inst, error=error, issued=issued
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/providers", name="staff_providers", response_class=HTMLResponse)
def institutions(request: Request, db: DB, ctx: Admin) -> HTMLResponse:
    return _list(request, db, ctx)


@router.post("/providers", name="staff_provider_create")
def create_institution(
    request: Request,
    db: DB,
    ctx: Admin,
    name: Annotated[str, Form(max_length=200)] = "",
    code: Annotated[str, Form(max_length=40)] = "",
    email: Annotated[str, Form(max_length=254)] = "",
    note: Annotated[str, Form(max_length=500)] = "",
) -> Response:
    try:
        inst = providers.create_institution(
            db, name=name, code=code, email=email, note=note, staff_id=ctx.staff.id
        )
    except RuleViolation as exc:
        db.rollback()
        return _list(request, db, ctx, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_provider", institution_id=inst.id)))


@router.get("/providers/{institution_id}", name="staff_provider", response_class=HTMLResponse)
def institution(request: Request, db: DB, institution_id: uuid.UUID, ctx: Admin) -> HTMLResponse:
    return _one(request, db, ctx, _institution(db, institution_id))


@router.post("/providers/{institution_id}/active", name="staff_provider_active")
def institution_active(
    request: Request, db: DB, institution_id: uuid.UUID, ctx: Admin, active: Annotated[str, Form()] = ""
) -> Response:
    inst = _institution(db, institution_id)
    providers.set_institution_active(db, inst, active == "1", staff_id=ctx.staff.id)
    return _see_other(str(request.url_for("staff_provider", institution_id=inst.id)))


@router.post("/providers/{institution_id}/users", name="staff_provider_user_create")
def create_user(
    request: Request,
    db: DB,
    institution_id: uuid.UUID,
    ctx: Admin,
    username: Annotated[str, Form(max_length=254)] = "",
    display_name: Annotated[str, Form(max_length=120)] = "",
) -> Response:
    inst = _institution(db, institution_id)
    try:
        issued = providers.create_user(
            db, inst, username=username, display_name=display_name, staff_id=ctx.staff.id
        )
    except RuleViolation as exc:
        db.rollback()
        return _one(request, db, ctx, _institution(db, institution_id), error=exc.code, status_code=400)
    db.refresh(inst)
    return _one(request, db, ctx, inst, issued=issued)


@router.post("/provider-users/{user_id}/reset", name="staff_provider_user_reset")
def reset_user(request: Request, db: DB, user_id: uuid.UUID, ctx: Admin) -> Response:
    user = _user(db, user_id)
    temporary = providers.reset_user(db, user, staff_id=ctx.staff.id)
    return _one(request, db, ctx, user.institution, issued=(user, temporary))


@router.post("/provider-users/{user_id}/active", name="staff_provider_user_active")
def user_active(
    request: Request, db: DB, user_id: uuid.UUID, ctx: Admin, active: Annotated[str, Form()] = ""
) -> Response:
    user = _user(db, user_id)
    providers.set_user_active(db, user, active == "1", staff_id=ctx.staff.id)
    return _see_other(str(request.url_for("staff_provider", institution_id=user.institution_id)))
