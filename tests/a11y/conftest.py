from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings
from tests.a11y.support import Site, serve_sites


@pytest.fixture
def sites(settings: PortalSettings, db_factory: sessionmaker[Session]) -> Iterator[list[Site]]:
    yield from serve_sites(settings, db_factory)
