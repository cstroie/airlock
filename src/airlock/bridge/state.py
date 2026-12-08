"""Bridge-local bookkeeping in SQLite (ADR 0017): one process, one user, nothing clinical
beyond study UIDs, instance counts and, for patients known only to the PACS, the CNP behind
their surrogate key (it never leaves the bridge host).

``study_seen`` implements the "no new instances for N minutes" half of completeness
(SPEC § 5.4): the time the instance count last changed.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from sqlalchemy import Integer, String, select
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


class ImportJournal(StateBase):
    """Studies stored to the PACS per upload: a retried import does not mistake its own
    earlier, partial store for a study that was already there."""

    __tablename__ = "import_journal"

    upload_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    study_uid: Mapped[str] = mapped_column(String(64), primary_key=True)
    stored_at: Mapped[datetime] = mapped_column(UTCDateTime)


class PacsOnlyPatient(StateBase):
    """Surrogate key -> CNP for patients found in the PACS but not in Hipocrate."""

    __tablename__ = "pacs_only_patient"

    key: Mapped[str] = mapped_column(String(17), primary_key=True)
    cnp: Mapped[str] = mapped_column(String(13), unique=True)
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

    def observe(
        self,
        study_uid: str,
        instances: int | None,
        now: datetime,
        *,
        not_after: datetime | None = None,
    ) -> datetime:
        """Record the current instance count; return when it last changed.

        ``not_after`` is the latest moment the study can have last received an instance, known
        from the PACS itself (its DICOM date and time plus a margin). A study the bridge meets
        for the first time, or whose count has not changed since, is therefore not "new" just
        because we only now looked at it. A count that changes is always dated ``now``.
        """
        count = instances if instances is not None else -1
        floor = min(now, not_after) if not_after is not None else now
        with self.sessions.begin() as db:
            row = db.get(StudySeen, study_uid)
            if row is None:
                db.add(StudySeen(study_uid=study_uid, instances=count, changed_at=floor, seen_at=now))
                return floor
            if row.instances != count:
                row.instances, row.changed_at = count, now
            elif floor < row.changed_at:
                row.changed_at = floor
            row.seen_at = now
            return row.changed_at

    def imported(self, upload_id: str) -> set[str]:
        with self.sessions() as db:
            return set(
                db.scalars(select(ImportJournal.study_uid).where(ImportJournal.upload_id == upload_id))
            )

    def record_import(self, upload_id: str, study_uid: str, now: datetime) -> None:
        with self.sessions.begin() as db:
            if db.get(ImportJournal, (upload_id, study_uid)) is None:
                db.add(ImportJournal(upload_id=upload_id, study_uid=study_uid, stored_at=now))

    def remember_pacs_only(self, key: str, cnp: str, now: datetime) -> None:
        with self.sessions.begin() as db:
            row = db.get(PacsOnlyPatient, key)
            if row is None:
                db.add(PacsOnlyPatient(key=key, cnp=cnp, seen_at=now))
            elif row.cnp != cnp:  # a 64-bit collision: never map one key to two people
                raise ValueError("surrogate key collision")
            else:
                row.seen_at = now

    def cnp_for(self, key: str) -> str | None:
        with self.sessions() as db:
            row = db.get(PacsOnlyPatient, key)
            return row.cnp if row is not None else None
