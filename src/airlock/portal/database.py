"""Request-scoped database session: one transaction per request, committed before the
response is sent (``scope="function"``), rolled back on any exception."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends
from sqlalchemy.orm import Session
from starlette.requests import Request


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.db() as session:
        try:
            yield session
            session.commit()
        except BaseException:
            session.rollback()
            raise


DB = Annotated[Session, Depends(get_db, scope="function")]
