"""Administration on the staff site (M15, SPEC D98): the institution's parameters and the staff
accounts (create, roles, reset, disable). Administrators only; every change needs a fresh password
check and is audited. One-time passwords are shown once and never stored in clear."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from airlock.config import PortalSettings
from airlock.portal import langtools, languages
from airlock.portal.access.deps import StaffContext, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.models import Role, Staff, WebSession
from airlock.portal.services import app_settings, passkeys, staff_accounts
from airlock.portal.services.errors import RuleViolation
from airlock.portal.settings_live import refresh
from airlock.portal.web.staff_me import need_fresh
from airlock.portal.web.staff_release import _page, _see_other

router = APIRouter()
SettingsAdmin = Annotated[StaffContext, Depends(require(Perm.SETTINGS_ADMIN))]
StaffAdmin = Annotated[StaffContext, Depends(require(Perm.STAFF_ADMIN))]


# -- settings -------------------------------------------------------------------------------------


def _rows(db: Session, request: Request) -> list[dict[str, object]]:
    base: PortalSettings = request.app.state.base_settings
    stored = app_settings.overrides(db)
    groups: list[dict[str, object]] = []
    for group in app_settings.GROUPS:
        items = []
        for spec in (s for s in app_settings.SPECS if s.group == group):
            row = stored.get(spec.key)
            default = app_settings.default_of(base, spec)
            value = row.value if row is not None else default
            if spec.localized:
                fields = [
                    (f"{spec.key}.{loc}", loc, (value or {}).get(loc, ""), (default or {}).get(loc, ""))
                    for loc in languages.packs()
                ]
            else:
                fields = [
                    (spec.key, "", app_settings.display(spec, value), app_settings.display(spec, default))
                ]
            items.append({"spec": spec, "fields": fields, "row": row})
        groups.append({"name": group, "items": items})
    return groups


def _settings_page(
    request: Request,
    db: Session,
    ctx: StaffContext,
    *,
    status_code: int = 200,
    error: str | None = None,
    bad: str = "",
    group: str = "",
    saved: str = "",
    submitted: dict[str, str] | None = None,
) -> HTMLResponse:
    return _page(
        request,
        "staff/settings.html",
        ctx,
        status_code=status_code,
        groups=_rows(db, request),
        error=error,
        bad=bad,
        group=group,
        saved=saved,
        submitted=submitted or {},
    )


@router.get("/admin/settings", name="staff_settings", response_class=HTMLResponse)
def settings_view(request: Request, db: DB, ctx: SettingsAdmin, saved: str = "") -> HTMLResponse:
    return _settings_page(request, db, ctx, saved=saved if saved in app_settings.GROUPS else "")


@router.post("/admin/settings/{group}", name="staff_settings_save")
async def settings_save(request: Request, db: DB, ctx: SettingsAdmin, group: str) -> Response:
    if group not in app_settings.GROUPS:
        raise HTTPException(status_code=404)
    if (redirect := need_fresh(request, ctx, "/admin/settings")) is not None:
        return redirect
    form = {k: v for k, v in (await request.form()).items() if isinstance(v, str) and k != "csrf"}
    base: PortalSettings = request.app.state.base_settings

    def work() -> str | tuple[str, str]:
        try:
            app_settings.save(db, base, form, group, actor=ctx.staff.username)
        except RuleViolation as exc:
            db.rollback()
            return exc.code, exc.field or ""
        return ""

    result = await run_in_threadpool(work)
    if isinstance(result, tuple):
        return _settings_page(
            request, db, ctx, status_code=400, error=result[0], bad=result[1], group=group, submitted=form
        )
    db.commit()
    refresh(request.app, force=True)  # this process follows at once; the others within seconds
    return _see_other(str(request.url_for("staff_settings")) + f"?saved={group}")


# -- languages (M18) -------------------------------------------------------------------------------


def _languages_page(
    request: Request,
    ctx: StaffContext,
    *,
    status_code: int = 200,
    error: str | None = None,
    saved: bool = False,
    chosen: tuple[list[str], str] | None = None,
) -> HTMLResponse:
    settings: PortalSettings = request.app.state.settings
    active = set(languages.active_of(settings.languages_active))
    rows = []
    for code, pack in languages.packs().items():
        done, total = langtools.completeness(code)
        rows.append(
            {
                "pack": pack,
                "on": code in active if chosen is None else code in {*chosen[0], languages.SOURCE},
                "translated": done,
                "total": total,
                "percent": round(100 * done / total) if total else 0,
            }
        )
    return _page(
        request,
        "staff/languages.html",
        ctx,
        status_code=status_code,
        rows=rows,
        default=chosen[1] if chosen else settings.language_default,
        error=error,
        saved=saved,
    )


@router.get("/admin/languages", name="staff_languages", response_class=HTMLResponse)
def languages_view(request: Request, ctx: SettingsAdmin, saved: str = "") -> HTMLResponse:
    return _languages_page(request, ctx, saved=bool(saved))


@router.post("/admin/languages", name="staff_languages_save")
async def languages_save(request: Request, db: DB, ctx: SettingsAdmin) -> Response:
    if (redirect := need_fresh(request, ctx, "/admin/languages")) is not None:
        return redirect
    form = await request.form()
    active = [str(v) for v in form.getlist("active")]
    default = str(form.get("default", ""))
    base: PortalSettings = request.app.state.base_settings

    def work() -> str:
        try:
            if default != languages.SOURCE and default not in active:
                raise RuleViolation("languages.default_inactive")
            app_settings.save(
                db,
                base,
                {"languages_active": ",".join(active), "language_default": default},
                app_settings.LANGUAGES_GROUP,
                actor=ctx.staff.username,
            )
        except RuleViolation as exc:
            db.rollback()
            return exc.code
        return ""

    error = await run_in_threadpool(work)
    if error:
        return _languages_page(request, ctx, status_code=400, error=error, chosen=(active, default))
    db.commit()
    refresh(request.app, force=True)
    return _see_other(str(request.url_for("staff_languages")) + "?saved=1")


# -- staff accounts -------------------------------------------------------------------------------


def _member(db: Session, staff_id: uuid.UUID) -> Staff:
    member = db.get(Staff, staff_id)
    if member is None:
        raise HTTPException(status_code=404)
    return member


def _roles(values: list[str]) -> set[Role]:
    try:
        return {Role(v) for v in values}
    except ValueError:
        raise RuleViolation("staff.bad_role") from None


def _list_page(
    request: Request, db: Session, ctx: StaffContext, *, error: str | None = None, status_code: int = 200
) -> HTMLResponse:
    members = list(db.scalars(select(Staff).order_by(Staff.username)))
    return _page(
        request,
        "staff/admin_staff.html",
        ctx,
        status_code=status_code,
        members=members,
        all_roles=list(Role),
        error=error,
    )


def _member_page(
    request: Request,
    db: Session,
    ctx: StaffContext,
    member: Staff,
    *,
    error: str | None = None,
    status_code: int = 200,
    done: str = "",
) -> HTMLResponse:
    sessions = db.scalars(select(WebSession.id).where(WebSession.subject_id == member.id)).all()
    return _page(
        request,
        "staff/admin_member.html",
        ctx,
        status_code=status_code,
        member=member,
        all_roles=list(Role),
        key_count=len(passkeys.keys(db, "staff", member.id)),
        session_count=len(sessions),
        is_self=member.id == ctx.staff.id,
        error=error,
        done=done,
    )


def _issued(request: Request, ctx: StaffContext, member: Staff, password: str, *, new: bool) -> HTMLResponse:
    response = _page(request, "staff/admin_issued.html", ctx, member=member, password=password, new=new)
    response.headers["cache-control"] = "no-store"
    return response


def _end_sessions(db: Session, member: Staff) -> None:
    db.execute(delete(WebSession).where(WebSession.subject_id == member.id))


@router.get("/admin/staff", name="staff_admin", response_class=HTMLResponse)
def staff_list(request: Request, db: DB, ctx: StaffAdmin) -> HTMLResponse:
    return _list_page(request, db, ctx)


@router.post("/admin/staff", name="staff_admin_create")
def create(
    request: Request,
    db: DB,
    ctx: StaffAdmin,
    username: Annotated[str, Form(max_length=64)],
    display_name: Annotated[str, Form(max_length=120)],
    role: Annotated[list[str] | None, Form()] = None,
) -> Response:
    if (redirect := need_fresh(request, ctx, "/admin/staff")) is not None:
        return redirect
    try:
        name = " ".join(display_name.split())
        if not 3 <= len(name) <= 120 or not username.strip():
            raise RuleViolation("staff.name_required")
        if not all(c.isalnum() or c in "._-" for c in username.strip()):
            raise RuleViolation("staff.bad_username")
        roles = _roles(role or [])
        if not roles:
            raise RuleViolation("staff.role_required")
        member, temporary = staff_accounts.create(
            db,
            username=username,
            display_name=name,
            roles=roles,
            actor=ctx.staff.username,
            actor_type="staff",
        )
    except RuleViolation as exc:
        db.rollback()
        return _list_page(request, db, ctx, error=exc.code, status_code=400)
    return _issued(request, ctx, member, temporary, new=True)


@router.get("/admin/staff/{staff_id}", name="staff_admin_member", response_class=HTMLResponse)
def member_view(
    request: Request, db: DB, ctx: StaffAdmin, staff_id: uuid.UUID, done: str = ""
) -> HTMLResponse:
    return _member_page(request, db, ctx, _member(db, staff_id), done=done[:20])


def _guard(request: Request, ctx: StaffContext, member: Staff) -> Response | None:
    return need_fresh(request, ctx, f"/admin/staff/{member.id}")


def _back(request: Request, member: Staff, done: str) -> Response:
    return _see_other(str(request.url_for("staff_admin_member", staff_id=member.id)) + f"?done={done}")


@router.post("/admin/staff/{staff_id}/roles", name="staff_admin_roles")
def roles(
    request: Request,
    db: DB,
    ctx: StaffAdmin,
    staff_id: uuid.UUID,
    role: Annotated[list[str] | None, Form()] = None,
) -> Response:
    member = _member(db, staff_id)
    if (redirect := _guard(request, ctx, member)) is not None:
        return redirect
    try:
        wanted = _roles(role or [])
        if member.id == ctx.staff.id:
            raise RuleViolation("staff.self_edit")  # nobody changes their own rights
        if not wanted:
            raise RuleViolation("staff.role_required")
        staff_accounts.set_roles(db, member, wanted, actor=ctx.staff.username, actor_type="staff")
    except RuleViolation as exc:
        db.rollback()
        return _member_page(request, db, ctx, _member(db, staff_id), error=exc.code, status_code=400)
    _end_sessions(db, member)  # rights are read at login; the next one sees the new roles
    return _back(request, member, "roles")


@router.post("/admin/staff/{staff_id}/password", name="staff_admin_password")
def reset_password(request: Request, db: DB, ctx: StaffAdmin, staff_id: uuid.UUID) -> Response:
    member = _member(db, staff_id)
    if (redirect := _guard(request, ctx, member)) is not None:
        return redirect
    if member.id == ctx.staff.id:
        return _member_page(request, db, ctx, member, error="staff.self_edit", status_code=400)
    temporary = staff_accounts.reset_password(db, member, actor=ctx.staff.username, actor_type="staff")
    _end_sessions(db, member)
    return _issued(request, ctx, member, temporary, new=False)


@router.post("/admin/staff/{staff_id}/factor", name="staff_admin_factor")
def reset_factor(request: Request, db: DB, ctx: StaffAdmin, staff_id: uuid.UUID) -> Response:
    member = _member(db, staff_id)
    if (redirect := _guard(request, ctx, member)) is not None:
        return redirect
    if member.id == ctx.staff.id:
        return _member_page(request, db, ctx, member, error="staff.self_edit", status_code=400)
    staff_accounts.reset_totp(db, member, actor=ctx.staff.username, actor_type="staff")
    passkeys.remove_all(db, "staff", member.id)
    _end_sessions(db, member)
    return _back(request, member, "factor")


@router.post("/admin/staff/{staff_id}/active", name="staff_admin_active")
def set_active(
    request: Request, db: DB, ctx: StaffAdmin, staff_id: uuid.UUID, active: Annotated[str, Form(max_length=5)]
) -> Response:
    member = _member(db, staff_id)
    if (redirect := _guard(request, ctx, member)) is not None:
        return redirect
    try:
        if member.id == ctx.staff.id:
            raise RuleViolation("staff.self_edit")
        staff_accounts.set_active(db, member, active == "1", actor=ctx.staff.username, actor_type="staff")
    except RuleViolation as exc:
        db.rollback()
        return _member_page(request, db, ctx, _member(db, staff_id), error=exc.code, status_code=400)
    if active != "1":
        _end_sessions(db, member)
    return _back(request, member, "active")


@router.post("/admin/staff/{staff_id}/reviewed", name="staff_admin_reviewed")
def reviewed(request: Request, db: DB, ctx: StaffAdmin, staff_id: uuid.UUID) -> Response:
    member = _member(db, staff_id)
    if (redirect := _guard(request, ctx, member)) is not None:
        return redirect
    staff_accounts.mark_reviewed(db, member, actor=ctx.staff.username)
    return _back(request, member, "reviewed")


@router.post("/admin/staff/{staff_id}/sessions", name="staff_admin_sessions")
def end_sessions(request: Request, db: DB, ctx: StaffAdmin, staff_id: uuid.UUID) -> Response:
    member = _member(db, staff_id)
    if (redirect := _guard(request, ctx, member)) is not None:
        return redirect
    if member.id != ctx.staff.id:
        _end_sessions(db, member)
    return _back(request, member, "sessions")
