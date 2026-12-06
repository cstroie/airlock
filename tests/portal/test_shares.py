# ruff: noqa: F811  (pytest fixtures imported from test_retrieval)
"""M16: share with the doctor (SPEC D99): PIN, scope, validity capped by the parent's own
access, decided again at every file request, revocation and the parent's view of the activity."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings, Vhost
from airlock.portal.models import (
    AccessGrant,
    AuditLog,
    DoctorShare,
    DoctorShareEvent,
    Notification,
    Pack,
    Patient,
    Restriction,
    RetrievalRequest,
    Staff,
    Study,
    StudyHold,
)
from airlock.portal.services import shares
from airlock.portal.web import requests_public
from airlock.shared.db import utcnow
from tests.portal.staff_support import csrf_of
from tests.portal.test_retrieval import (  # noqa: F401  (fixtures)
    PDF,
    WEBP,
    World,
    _deliver_all,
    _only_request,
    _preview_zip,
    _put,
    _request,
    clock,
    no_access_cache,
    settings,
    world,
)

DOCTOR = "dr.pop@clinic.example.ro"
PACK = b"PK-pack-bytes-for-the-doctor"


def _ready(w: World, *keys: str) -> RetrievalRequest:
    assert _request(w, *(keys or ("DX",))).status_code == 303  # type: ignore[attr-defined]
    req = _only_request(w.factory)
    _deliver_all(w, req, PACK)
    assert _put(w.bridge, "/bridge/reports/1.2.3.2", PDF).status_code == 200  # type: ignore[attr-defined]
    return req


def _csrf(w: World) -> str:
    return csrf_of(w.public.get("/visits").text)


def _share(
    w: World, req: RetrievalRequest, *keys: str, email: str = DOCTOR, days: int = 7
) -> tuple[object, str | None]:
    r = w.public.post(
        f"/requests/{req.id}/shares",
        data={
            "csrf": _csrf(w),
            "study[]": [str(w.studies[k]) for k in (keys or ("DX",))],
            "email": email,
            "days": str(days),
        },
    )
    pin = r.text.split('class="pt-code">')[1].split("<")[0].strip() if r.status_code == 200 else None
    return r, pin


def _token(factory: Callable[[], Session]) -> str:
    with factory() as db:
        note = db.scalars(select(Notification).where(Notification.template == "email.share_link")).all()[-1]
        return str(note.params["path"])


def _open(w: World, make_client: Callable[..., TestClient], path: str, pin: str) -> TestClient:
    doctor = make_client()
    page = doctor.get(path)
    assert page.status_code == 200
    r = doctor.post(path, data={"csrf": csrf_of(page.text), "pin": pin}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith(f"{path}/files")
    return doctor


def test_share_from_link_to_files_and_activity(
    world: World, make_client: Callable[..., TestClient], settings: PortalSettings
) -> None:
    w = world
    req = _ready(w)
    page = w.public.get(f"/requests/{req.id}")
    assert "/shares" in page.text
    r, pin = _share(w, req)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"  # type: ignore[attr-defined]
    assert pin and len(pin) == 6 and DOCTOR in r.text  # type: ignore[attr-defined]

    with w.factory() as db:
        share = db.scalars(select(DoctorShare)).one()
        assert share.pin_hash and pin not in share.pin_hash and share.valid_until > utcnow()
        note = db.scalars(select(Notification).where(Notification.template == "email.share_link")).one()
        assert note.recipient == DOCTOR
        assert str(note.params).count("Marinescu") == 0 and "Matei" not in str(note.params)
        assert pin not in str(note.params)
    path = _token(w.factory)
    assert path.startswith("/d/")

    doctor = make_client()
    assert doctor.get(f"{path}/pack").status_code == 404  # not before the PIN
    assert doctor.get("/d/not-a-token").status_code == 404
    page = doctor.get(path)
    c = csrf_of(page.text)
    bad = "000000" if pin != "000000" else "111111"
    assert doctor.post(path, data={"csrf": c, "pin": bad}).status_code == 400
    r = doctor.post(path, data={"csrf": c, "pin": pin}, follow_redirects=False)
    assert r.status_code == 303
    files = doctor.get(f"{path}/files")
    assert files.status_code == 200 and "Rx genunchi" in files.text and "Matei M." in files.text
    assert "Marinescu" not in files.text
    assert doctor.get(f"{path}/preview/{w.studies['DX']}").status_code == 200
    frame = doctor.get(f"{path}/preview/{w.studies['DX']}/1/2.webp")
    assert frame.status_code == 200 and frame.content == WEBP
    assert doctor.get(f"{path}/preview/{w.studies['DX']}/1/9.webp").status_code == 404
    rep = doctor.get(f"{path}/report/{w.studies['DX']}")
    assert rep.status_code == 200 and rep.content == PDF
    got = doctor.get(f"{path}/pack")
    assert got.status_code == 200 and got.content == PACK
    assert doctor.get(f"{path}/preview/{w.studies['MR']}").status_code == 404  # not shared
    assert doctor.get(f"{path}/report/{w.studies['MR']}").status_code == 404

    # Another browser holding the link but not the PIN gets nothing.
    other = make_client()
    other.get(path)
    assert other.get(f"{path}/pack").status_code == 404
    assert other.get(f"{path}/files", follow_redirects=False).status_code == 303

    # The parent sees what was opened; the history and the audit log carry it too.
    seen = w.public.get(f"/requests/{req.id}/shares")
    assert seen.status_code == 200
    for label in ("Deschis linkul", "previzualizare", "raport", "pachetul de imagini"):
        assert label.lower() in seen.text.lower(), label
    with w.factory() as db:
        kinds = [e.kind for e in db.scalars(select(DoctorShareEvent).order_by(DoctorShareEvent.id))]
        assert kinds == ["open", "preview", "report", "pack"]
        actions = set(db.scalars(select(AuditLog.action).where(AuditLog.action.like("share.%"))))
        assert {"share.create", "share.open", "share.preview", "share.report", "share.pack"} <= actions
        assert db.scalars(select(Pack)).one().downloads == 1  # the pack counts like the parent's own
    hist = w.public.get(f"/patients/{w.patient_id}/history")
    assert hist.status_code == 200 and "medic" in hist.text.lower()


def test_pin_locks_and_the_parent_issues_a_new_one(
    world: World, make_client: Callable[..., TestClient]
) -> None:
    w = world
    req = _ready(w)
    _r, pin = _share(w, req)
    assert pin
    path = _token(w.factory)
    doctor = make_client()
    c = csrf_of(doctor.get(path).text)
    wrong = "123456" if pin != "123456" else "654321"
    for _ in range(shares.MAX_PIN_ATTEMPTS):
        doctor.post(path, data={"csrf": c, "pin": wrong})
    assert (
        doctor.post(path, data={"csrf": c, "pin": pin}).status_code == 403
    )  # locked even with the right PIN
    with w.factory() as db:
        share = db.scalars(select(DoctorShare)).one()
        assert share.locked_at is not None
        sid = share.id
        assert db.scalars(select(AuditLog).where(AuditLog.action == "share.locked")).one()
    r = w.public.post(f"/requests/{req.id}/shares/{sid}/pin", data={"csrf": _csrf(w)})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    fresh = r.text.split('class="pt-code">')[1].split("<")[0].strip()
    assert doctor.post(path, data={"csrf": c, "pin": pin}).status_code == 400  # the old one is dead
    assert doctor.post(path, data={"csrf": c, "pin": fresh}, follow_redirects=False).status_code == 303


def test_revoking_ends_the_share_at_once(world: World, make_client: Callable[..., TestClient]) -> None:
    w = world
    req = _ready(w)
    _r, pin = _share(w, req)
    assert pin
    path = _token(w.factory)
    doctor = _open(w, make_client, path, pin)
    assert doctor.get(f"{path}/pack").status_code == 200
    with w.factory() as db:
        sid = db.scalars(select(DoctorShare)).one().id
    mine = w.public.post(
        f"/requests/{req.id}/shares/{sid}/revoke", data={"csrf": _csrf(w)}, follow_redirects=False
    )
    assert mine.status_code == 303
    assert doctor.get(f"{path}/files").status_code == 404
    assert doctor.get(f"{path}/pack").status_code == 404
    assert doctor.get(f"{path}/preview/{w.studies['DX']}/1/1.webp").status_code == 404
    assert make_client().get(path).status_code == 404
    page = w.public.get(f"/requests/{req.id}/shares")
    assert "Retrasă" in page.text and "PIN nou" not in page.text
    with w.factory() as db:
        assert db.scalars(select(AuditLog).where(AuditLog.action == "share.revoke")).one()


def test_access_ends_when_the_parents_access_ends(
    world: World, make_client: Callable[..., TestClient]
) -> None:
    w = world
    req = _ready(w)
    _r, pin = _share(w, req)
    assert pin
    path = _token(w.factory)
    doctor = _open(w, make_client, path, pin)
    assert doctor.get(f"{path}/files").status_code == 200

    # A hold on the study.
    with w.factory.begin() as db:
        staff = Staff(username="rad", display_name="Rad", password_hash="x")
        db.add(staff)
        db.flush()
        db.add(StudyHold(study_id=w.studies["DX"], reason="sigiliu", placed_by=staff.id))
    assert doctor.get(f"{path}/files").status_code == 404
    assert doctor.get(f"{path}/report/{w.studies['DX']}").status_code == 404
    with w.factory.begin() as db:
        for h in db.scalars(select(StudyHold)):
            db.delete(h)
    assert doctor.get(f"{path}/files").status_code == 200

    # A restriction on the parent.
    with w.factory.begin() as db:
        db.add(
            Restriction(
                patient_id=w.patient_id,
                requester_id=w.requester_id,
                person_name="Andreea Marinescu",
                person_relation="mother",
                reason="court order",
                document_ref="1/2026",
                created_by=staff.id,
            )
        )
    assert doctor.get(f"{path}/files").status_code == 404
    with w.factory.begin() as db:
        for x in db.scalars(select(Restriction)):
            db.delete(x)
    assert doctor.get(f"{path}/files").status_code == 200

    # The grant is revoked, then the account is closed.
    with w.factory.begin() as db:
        g = db.scalars(select(AccessGrant)).one()
        g.status = "revoked"
    assert doctor.get(f"{path}/pack").status_code == 404
    with w.factory.begin() as db:
        g = db.scalars(select(AccessGrant)).one()
        g.status = "active"
    assert doctor.get(f"{path}/pack").status_code == 200

    # The share's own end.
    with w.factory.begin() as db:
        db.scalars(select(DoctorShare)).one().valid_until = utcnow() - timedelta(seconds=1)
    assert doctor.get(f"{path}/files").status_code == 404


def test_the_patient_turning_eighteen_ends_it(world: World, make_client: Callable[..., TestClient]) -> None:
    w = world
    req = _ready(w)
    _r, pin = _share(w, req)
    assert pin
    path = _token(w.factory)
    doctor = _open(w, make_client, path, pin)
    with w.factory.begin() as db:
        p = db.get(Patient, w.patient_id)
        assert p is not None
        today = utcnow().date()
        p.birth_date = date(today.year - 18, today.month, 1) - timedelta(days=1)
    assert doctor.get(f"{path}/files").status_code == 404


def test_validity_never_beyond_the_parents_access(world: World, settings: PortalSettings) -> None:
    w = world
    req = _ready(w)
    soon = utcnow() + timedelta(days=2)
    with w.factory.begin() as db:
        db.scalars(select(AccessGrant)).one().valid_until = soon
    r, _pin = _share(w, req, days=20)
    assert r.status_code == 200  # type: ignore[attr-defined]
    with w.factory() as db:
        share = db.scalars(select(DoctorShare)).one()
        assert abs((share.valid_until - soon).total_seconds()) < 5

    # Unit: a representative's access stops on the 18th birthday, a self-grant has no such end.
    with w.factory() as db:
        patient = db.get(Patient, w.patient_id)
        assert patient is not None
        req_row = db.get(RetrievalRequest, req.id)
        assert req_row is not None
        with w.factory.begin() as other:
            g = other.scalars(select(AccessGrant)).one()
            g.valid_until = None
        horizon = shares.access_horizon(db, req_row, w.requester_id, now=utcnow(), tz=settings.timezone)
        assert isinstance(horizon, datetime)
        assert horizon.year == patient.birth_date.year + 18


def test_rules_and_limits(
    world: World, make_client: Callable[..., TestClient], settings: PortalSettings
) -> None:
    w = world
    req = _ready(w)
    assert _share(w, req, email="not-an-address")[0].status_code == 400  # type: ignore[attr-defined]
    assert _share(w, req, days=0)[0].status_code in (400, 422)  # type: ignore[attr-defined]
    assert _share(w, req, days=settings.share_max_days + 1)[0].status_code == 400  # type: ignore[attr-defined]
    assert _share(w, req, "MR")[0].status_code == 400  # a study outside the request  # type: ignore[attr-defined]
    with w.factory() as db:
        assert db.scalars(select(DoctorShare)).all() == []

    for _ in range(shares.MAX_ACTIVE_PER_REQUEST):
        assert _share(w, req)[0].status_code == 200  # type: ignore[attr-defined]
    too_many = _share(w, req)[0]
    assert too_many.status_code == 400 and "maxim" in too_many.text  # type: ignore[attr-defined]

    # Somebody else's request is not found, and a stranger has no way in.
    stranger = make_client()
    assert stranger.get(f"/requests/{req.id}/shares", follow_redirects=False).status_code in (303, 403)
    assert stranger.post(f"/requests/{req.id}/shares", data={}).status_code in (403, 422)


def test_a_fresh_password_is_needed(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    w = world
    req = _ready(w)
    later = utcnow() + timedelta(minutes=11)
    monkeypatch.setattr(requests_public, "utcnow", lambda: later)
    r = w.public.get(f"/requests/{req.id}/shares", follow_redirects=False)
    assert r.status_code == 303 and "/reauth?next=" in r.headers["location"]
    posted = w.public.post(
        f"/requests/{req.id}/shares",
        data={"csrf": _csrf(w), "study[]": [str(w.studies["DX"])], "email": DOCTOR, "days": "3"},
        follow_redirects=False,
    )
    assert posted.status_code == 303 and "/reauth" in posted.headers["location"]
    with w.factory() as db:
        assert db.scalars(select(DoctorShare)).all() == []


def test_a_partial_share_offers_no_pack(world: World, make_client: Callable[..., TestClient]) -> None:
    w = world
    with w.factory.begin() as db:
        mr = db.get(Study, w.studies["MR"])
        assert mr is not None
        mr.report_status = "final"
    assert _request(w, "DX", "MR").status_code == 303  # type: ignore[attr-defined]
    req = _only_request(w.factory)
    assert _put(w.bridge, f"/bridge/previews/{req.id}/1.2.3.1", _preview_zip()).status_code == 200  # type: ignore[attr-defined]
    _deliver_all(w, req, PACK)
    r, pin = _share(w, req, "DX")
    assert pin, r.text  # type: ignore[attr-defined]
    path = _token(w.factory)
    doctor = _open(w, make_client, path, pin)
    page = doctor.get(f"{path}/files")
    assert "Rx genunchi" in page.text and "RM genunchi" not in page.text
    assert "/pack" not in page.text and doctor.get(f"{path}/pack").status_code == 404
    assert doctor.get(f"{path}/preview/{w.studies['DX']}").status_code == 200


def test_public_site_only(make_client: Callable[..., TestClient]) -> None:
    staff = make_client(vhost=Vhost.STAFF)
    assert staff.get("/d/anything").status_code == 404
