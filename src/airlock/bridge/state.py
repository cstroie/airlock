"""Bridge-local bookkeeping in SQLite (ADR 0017): one process, one user, nothing clinical
beyond study UIDs and instance counts.

``study_seen`` implements the "no new instances for N minutes" half of completeness
(SPEC § 5.4): the time the instance count last changed.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from sqlalchemy import Integer, String
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from airlock.shared.db import UTCDateTime, make_engine, make_sessionmaker


class StateBase(DeclarativeBase):
    pass


class StudySeen(StateBase):
    __tablename__ = "study_seen"

    study_uid: Mapped[str] = mapped_column(String(64), primary_key=True)
    instances: Mapped[int] = mapped_column(Integer)
    changed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    seen_at: Mapped[datetime] = mapped_column(UTCDateTime)


class BridgeState:
    def __init__(self, sessions: sessionmaker[Session]) -> None:
        self.sessions = sessions

    @classmethod
    def open(cls, path: Path | str) -> BridgeState:
        url = "sqlite://" if str(path) == ":memory:" else f"sqlite:///{path}"
        engine = make_engine(url)
        StateBase.metadata.create_all(engine)
        return cls(make_sessionmaker(engine))

    def observe(self, study_uid: str, instances: int | None, now: datetime) -> datetime:
        """Record the current instance count; return when it last changed."""
        count = instances if instances is not None else -1
        with self.sessions.begin() as db:
            row = db.get(StudySeen, study_uid)
            if row is None:
                db.add(StudySeen(study_uid=study_uid, instances=count, changed_at=now, seen_at=now))
                return now
            if row.instances != count:
                row.instances, row.changed_at = count, now
            row.seen_at = now
            return row.changed_at
