"""Job queue. Runs on SQLite by default; set AIRLOCK_TEST_DATABASE_URL to a MariaDB URL
(CI does) to also exercise SKIP LOCKED with concurrent claimers."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from airlock.shared import jobs
from airlock.shared.db import Base, make_engine, make_sessionmaker, utcnow
from airlock.shared.jobs import Job, JobStatus

TEST_URL = os.environ.get("AIRLOCK_TEST_DATABASE_URL")


@pytest.fixture
def sessions(tmp_path: Path) -> Iterator[sessionmaker[Session]]:
    engine = make_engine(TEST_URL or f"sqlite:///{tmp_path / 'test.sqlite'}")
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield make_sessionmaker(engine)
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_claim_complete(sessions: sessionmaker[Session]) -> None:
    with sessions.begin() as s:
        job_id = jobs.enqueue(s, "pack.build", {"request": "r1"}).id
    with sessions.begin() as s:
        assert jobs.claim(s, "w1", ["preview.render"]) is None
        job = jobs.claim(s, "w1", ["pack.build"])
        assert job is not None and job.id == job_id and job.attempts == 1
    with sessions.begin() as s:
        assert jobs.claim(s, "w2", ["pack.build"]) is None  # leased
        assert not jobs.complete(s, job_id, "w2")  # not the owner
        assert jobs.complete(s, job_id, "w1")
    with sessions() as s:
        done = s.get(Job, job_id)
        assert done is not None and done.status == JobStatus.DONE and done.finished_at is not None


def test_expired_lease_is_reclaimed(sessions: sessionmaker[Session]) -> None:
    with sessions.begin() as s:
        job_id = jobs.enqueue(s, "pack.build", {}).id
    with sessions.begin() as s:
        assert jobs.claim(s, "dead", ["pack.build"], lease=timedelta(seconds=30))
    later = utcnow() + timedelta(minutes=1)
    with sessions.begin() as s:
        job = jobs.claim(s, "alive", ["pack.build"], now=later)
        assert job is not None and job.id == job_id and job.lease_owner == "alive" and job.attempts == 2
    with sessions.begin() as s:
        assert not jobs.heartbeat(s, job_id, "dead")
        assert jobs.heartbeat(s, job_id, "alive")


def test_fail_retries_with_backoff_then_gives_up(sessions: sessionmaker[Session]) -> None:
    with sessions.begin() as s:
        job_id = jobs.enqueue(s, "upload.import", {}, max_attempts=2).id
    with sessions.begin() as s:
        assert jobs.claim(s, "w", ["upload.import"])
        assert jobs.fail(s, job_id, "w", "PACS busy")
    with sessions() as s:
        job = s.get(Job, job_id)
        assert job is not None and job.status == JobStatus.QUEUED and job.run_after > utcnow()
    with sessions.begin() as s:
        assert jobs.claim(s, "w", ["upload.import"]) is None  # backoff not elapsed
        assert jobs.claim(s, "w", ["upload.import"], now=utcnow() + timedelta(minutes=2))
        assert jobs.fail(s, job_id, "w", "PACS busy again")
    with sessions() as s:
        job = s.get(Job, job_id)
        assert job is not None and job.status == JobStatus.FAILED and job.last_error == "PACS busy again"


@pytest.mark.skipif(not (TEST_URL or "").startswith(("mariadb", "mysql")), reason="needs MariaDB")
def test_concurrent_claims_skip_locked_rows(sessions: sessionmaker[Session]) -> None:
    with sessions.begin() as s:
        for i in range(2):
            jobs.enqueue(s, "pack.build", {"n": i})
    with sessions() as s1, sessions() as s2:
        a = jobs.claim(s1, "w1", ["pack.build"])  # row lock held: s1 not committed
        b = jobs.claim(s2, "w2", ["pack.build"])  # must not block, must get the other job
        assert a is not None and b is not None and a.id != b.id
        s1.commit()
        s2.commit()
