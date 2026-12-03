"""Management indicators on the staff site (``indicators.read``: head, auditor; KPI.md, M9).
Aggregates only; the CSV is the monthly report's source."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from airlock.portal import audit
from airlock.portal.access.deps import StaffContext, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.services import indicators
from airlock.portal.web.staff_release import _page
from airlock.shared.db import utcnow

router = APIRouter()
Reader = Annotated[StaffContext, Depends(require(Perm.INDICATORS_READ))]


def _month(request: Request) -> indicators.Month:
    tz: str = request.app.state.settings.timezone
    try:
        return indicators.Month.parse(request.query_params.get("month", "")[:7])
    except ValueError:
        return indicators.Month.containing(utcnow(), tz)


@router.get("/indicators", name="staff_indicators", response_class=HTMLResponse)
def page(request: Request, db: DB, ctx: Reader) -> HTMLResponse:
    month = _month(request)
    rows = indicators.compute(db, month, request.app.state.settings.timezone)
    return _page(request, "staff/indicators.html", ctx, month=month, rows=rows)


@router.get("/indicators.csv", name="staff_indicators_csv")
def csv(request: Request, db: DB, ctx: Reader) -> Response:
    month = _month(request)
    rows = indicators.compute(db, month, request.app.state.settings.timezone)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="indicators.export",
        details={"month": str(month)},
    )
    return PlainTextResponse(
        "\n".join(indicators.csv_lines(month, rows)) + "\n",
        media_type="text/csv; charset=utf-8",
        headers={"content-disposition": f'attachment; filename="airlock-indicators-{month}.csv"'},
    )
