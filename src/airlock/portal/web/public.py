"""Public site (requesters, uploads, providers)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from airlock.portal.access.deps import public
from airlock.portal.templating import render

router = APIRouter(dependencies=[Depends(public())])


@router.get("/", name="home", response_class=HTMLResponse)
def home(request: Request) -> HTMLResponse:
    return render(request, "home.html")
