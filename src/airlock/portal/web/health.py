from __future__ import annotations

from fastapi import APIRouter, Depends

from airlock.portal.access.deps import public

router = APIRouter()


@router.get("/healthz", name="healthz", dependencies=[Depends(public())])
def healthz() -> dict[str, str]:
    """Liveness only: reveals no version, configuration or dependency state."""
    return {"status": "ok"}
