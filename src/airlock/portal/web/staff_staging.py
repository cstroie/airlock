"""Staging outbox on the staff site (M11c, STAGING § 3). Mounted only when
``AIRLOCK_STAGING=true``: the messages the sender kept for synthetic numbers
(``AIRLOCK_NOTIFY_SMS_BACKEND=staging``), so testers read SMS codes here, not in the journal."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from airlock.portal.access.deps import StaffContext, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.models import StagingMessage
from airlock.portal.web.staff_release import _page

router = APIRouter()
Me = Annotated[StaffContext, Depends(require(Perm.STAFF_HOME))]
SHOWN = 100


@router.get("/staging/outbox", name="staff_staging_outbox", response_class=HTMLResponse)
def outbox(request: Request, db: DB, ctx: Me) -> HTMLResponse:
    phone = request.query_params.get("phone", "").strip()[:16]
    query = select(StagingMessage).order_by(StagingMessage.created_at.desc()).limit(SHOWN)
    if phone:
        query = query.where(StagingMessage.recipient == phone)
    messages = list(db.scalars(query))
    return _page(request, "staff/staging_outbox.html", ctx, messages=messages, phone=phone)
