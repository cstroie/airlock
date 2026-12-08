"""Page prototypes with fictional data (docs/DESIGN.md). Mounted only in dev and test."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from airlock.portal.access.deps import public
from airlock.portal.templating import render

router = APIRouter(prefix="/_design", dependencies=[Depends(public())])

PAGES = {
    "ticket": "Ticket redemption — SMS step",
    "catalog": "Studies of a patient (account view)",
    "request": "Request status (airlock track)",
    "preview": "Mobile preview (lightbox)",
    "upload": "Send studies done elsewhere",
    "desk-ticket": "Front desk — issue a ticket",
}

# Fictional people and studies. No real data.
DEMO: dict[str, Any] = {
    "who": "Andreea Marinescu",
    "desk_session": None,
    "children": [
        {"id": "c1", "name": "Matei Marinescu", "born": "2016-04-11", "age": "10 ani"},
        {"id": "c2", "name": "Ilinca Marinescu", "born": "2020-09-02", "age": "6 ani"},
    ],
    "studies": [
        {
            "date": "2026-11-27",
            "mod": "MR",
            "desc": "RM genunchi drept, nativ",
            "series": 6,
            "images": 212,
            "state": "ok",
            "label": "Disponibilă, cu rezultat",
            "checked": True,
        },
        {
            "date": "2026-11-27",
            "mod": "DX",
            "desc": "Radiografie genunchi drept, 2 incidențe",
            "series": 2,
            "images": 2,
            "state": "ok",
            "label": "Disponibilă, rezultat ortopedie",
            "checked": True,
        },
        {
            "date": "2026-12-02",
            "mod": "US",
            "desc": "Ecografie articulară genunchi drept",
            "series": 1,
            "images": 14,
            "state": "wait",
            "label": "Se așteaptă rezultatul",
            "checked": False,
            "disabled": True,
        },
        {
            "date": "2025-03-14",
            "mod": "CT",
            "desc": "CT craniu, nativ",
            "series": 3,
            "images": 318,
            "state": "ok",
            "label": "Disponibilă, cu rezultat",
            "checked": False,
        },
        {
            "date": "2024-07-30",
            "mod": "DX",
            "desc": "Radiografie torace, incidență PA",
            "series": 1,
            "images": 1,
            "state": "held",
            "label": "Indisponibilă momentan",
            "checked": False,
            "disabled": True,
        },
    ],
    "req": {
        "number": "C-2026-04817",
        "received": "3 dec. 2026, 10:42",
        "due": "3 ian. 2027",
        "studies": 2,
        "size": "≈ 340 MB",
        "variant": "Original (DICOM, fără compresie suplimentară)",
    },
    # A synthetic head phantom stands in for a CT head.
    "preview": {
        "patient": "Matei Marinescu",
        "date": "2025-03-14",
        "study": "CT craniu, nativ",
        "series": [
            {"label": "Ax 5 mm", "frames": 32, "plane": "ax", "window": "soft"},
            {"label": "Ax 1 mm os", "frames": 120, "plane": "ax", "window": "bone"},
            {"label": "Cor MPR", "frames": 64, "plane": "cor", "window": "soft"},
            {"label": "Sag MPR", "frames": 64, "plane": "sag", "window": "soft"},
        ],
    },
}

DESK_SESSION = {"badge": "Radiologie · Ghișeu 2", "staff": "as. Elena Dobre"}


@router.get("", name="design_index", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    return render(request, "design/index.html", pages=PAGES)


@router.get("/{page}", name="design_page", response_class=HTMLResponse)
def page(request: Request, page: str) -> HTMLResponse:
    if page not in PAGES:
        raise HTTPException(status_code=404)
    context = dict(DEMO)
    if page == "desk-ticket":
        context.update(who=None, desk_session=DESK_SESSION)
    return render(request, f"design/{page}.html", **context)
