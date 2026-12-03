from __future__ import annotations

from fastapi import APIRouter

router = APIRouter()


@router.get("/healthz", name="healthz")
def healthz() -> dict[str, str]:
    """Liveness only: reveals no version, configuration or dependency state."""
    return {"status": "ok"}
