# ruff: noqa: F811  (pytest fixtures imported from test_retrieval)
"""M5c: third-party release (SPEC § 9): dual control for courts and police, delivery by a
link with a PIN, desk media, and confidential releases left out of the patient's history."""

from __future__ import annotations

from collections.abc import Callable

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal.models import (
    AuditLog,
    Notification,
    RequestStatus,
    RetrievalRequest,
    Role,
    StudyHold,
    ThirdPartyRelease,
)
from airlock.portal.services import thirdparty
from airlock.shared.jobs import Job
from tests.portal.staff_support import Clock, login, make_staff
from tests.portal.test_desk_housekeeping import _upload
from tests.portal.test_retrieval import (  # noqa: F401  (fixtures)
    World,
    _only_request,
    clock,
    no_access_cache,
    settings,
    world,
)

PDF = b"%PDF-1.7\n" + b"court order " * 50
MOTIVATION = "Adresa nr. 1234/2026 a instanței, dosar civil privind custodia."


def _staff(
    make_client: Callable[..., TestClient],
    factory: sessionmaker[Session],
    clock: Clock,
    name: str,
    roles: list[Role],
) -> tuple[TestClient, str, str]:
    _s, secret = make_staff(factory, name, roles)
    client = make_client(vhost=Vhost.STAFF)
    return client, login(client, name, secret, clock), secret


def _form(w: World, csrf: str, **over: object) -> dict[str, object]:
    return {
        "csrf": csrf,
        "recipient_kind": "court",
        "institution": "Judecătoria Sectorului 2",
        "person": "Grefier I. Popa",
        "legal_basis": "court_order",
        "motivation": MOTIVATION,
        "delivery": "link",
        "email": "grefa@just.example.ro",
        "phone": "0722 123 456",
        "study[]": [str(w.studies["DX"])],
    } | over


def _create(client: TestClient, w: World, form: dict[str, object], doc: bytes = PDF) -> object:
    return client.post(
        f"/patients/{w.patient_id}/releases",
        data=form,
        files={"document": ("order.pdf", doc, "application/pdf")},
        follow_redirects=False,
    )


def _status(w: World, request_id: object) -> str:
    with w.factory() as db:
        req = db.get(RetrievalRequest, request_id)
        assert req is not None
        return req.status


def _release(w: World) -> ThirdPartyRelease:
    with w.factory() as db:
        rel = db.scalars(select(ThirdPartyRelease)).one()
        db.expunge(rel)
        return rel


def test_court_release_needs_a_second_person(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    officer, csrf, _ = _staff(make_client, db_factory, clock, "officer", [Role.RELEASE_OFFICER])
    page = officer.get(f"/patients/{w.patient_id}/studies")
    assert f"/patients/{w.patient_id}/releases" in page.text

    assert _create(officer, w, _form(w, csrf), doc=b"").status_code == 400  # type: ignore[attr-defined]
    assert _create(officer, w, _form(w, csrf), doc=b"MZ\x90 not a document").status_code == 400  # type: ignore[attr-defined]
    assert _create(officer, w, _form(w, csrf, motivation="too short")).status_code == 400  # type: ignore[attr-defined]
    assert _create(officer, w, _form(w, csrf, email="")).status_code == 400  # type: ignore[attr-defined]
    no_report = _form(w, csrf) | {"study[]": [str(w.studies["MR"])]}
    assert _create(officer, w, no_report).status_code == 400  # type: ignore[attr-defined]

    r = _create(officer, w, _form(w, csrf))
    assert r.status_code == 303, r.text  # type: ignore[attr-defined]
    rel = _release(w)
    req = _only_request(w.factory)
    assert req.channel == "third_party" and req.status == RequestStatus.PENDING
    assert rel.needs_approval and rel.recipient_phone == "+40722123456" and rel.document_size == len(PDF)
    with w.factory() as db:
        assert not db.scalars(select(Job)).all()  # nothing is built before the second approval
        stored = db.get(ThirdPartyRelease, rel.id)
        assert stored is not None and PDF not in stored.document_enc
        assert thirdparty.document(stored, w.public.app.state.settings) == PDF  # type: ignore[attr-defined]

    page = officer.get(f"/releases/{rel.id}")
    assert page.status_code == 200 and "Judecătoria Sectorului 2" in page.text
    assert f"/releases/{rel.id}/approve" not in page.text
    doc = officer.get(f"/releases/{rel.id}/document")
    assert (
        doc.status_code == 200 and doc.content == PDF and "sandbox" in doc.headers["content-security-policy"]
    )

    # The creator cannot approve, even holding head; the generic request approval refuses it.
    boss, boss_csrf, boss_secret = _staff(
        make_client, db_factory, clock, "boss", [Role.HEAD, Role.RELEASE_OFFICER]
    )
    r = _create(boss, w, _form(w, boss_csrf, institution="IPJ Ilfov", recipient_kind="police"))
    assert r.status_code == 303  # type: ignore[attr-defined]
    with w.factory() as db:
        own = db.scalars(
            select(ThirdPartyRelease).where(ThirdPartyRelease.created_by != rel.created_by)
        ).one()
    r = boss.post(f"/releases/{own.id}/approve", data={"csrf": boss_csrf, "code": clock.code(boss_secret)})
    assert r.status_code == 400 and _status(w, own.request_id) == RequestStatus.PENDING

    rad, rad_csrf, _ = _staff(make_client, db_factory, clock, "rad", [Role.RADIOLOGY])
    r = rad.post(f"/requests/{req.id}/approve", data={"csrf": rad_csrf, "note": ""})
    assert r.status_code == 400 and _status(w, req.id) == RequestStatus.PENDING
    r = boss.post(f"/releases/{rel.id}/approve", data={"csrf": boss_csrf, "code": "000000"})
    assert r.status_code == 400 and _status(w, req.id) == RequestStatus.PENDING
    r = boss.post(
        f"/releases/{rel.id}/approve",
        data={"csrf": boss_csrf, "code": clock.code(boss_secret)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert _status(w, req.id) == RequestStatus.APPROVED
    with w.factory() as db:
        approved = db.get(ThirdPartyRelease, rel.id)
        assert approved is not None and approved.approved_by is not None
        job = db.scalars(select(Job)).one()
        assert job.type == "pack.build" and job.payload["zip"] and not job.payload["iso"]

    desk, desk_csrf, _ = _staff(make_client, db_factory, clock, "desk", [Role.FRONT_DESK])
    assert desk.get("/releases").status_code == 403
    assert _create(desk, w, _form(w, desk_csrf)).status_code == 403  # type: ignore[attr-defined]


def test_link_and_pin_deliver_the_pack(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    officer, csrf, _ = _staff(make_client, db_factory, clock, "officer", [Role.RELEASE_OFFICER])
    form = _form(
        w,
        csrf,
        recipient_kind="hospital",
        institution="Spitalul Județean Cluj",
        legal_basis="continuity_of_care",
    )
    assert _create(officer, w, form).status_code == 303  # type: ignore[attr-defined]
    req = _only_request(w.factory)
    assert req.status == RequestStatus.APPROVED  # a hospital needs no second approval
    rel = _release(w)
    assert officer.post(f"/releases/{rel.id}/pin", data={"csrf": csrf}).status_code == 400  # no link yet

    data = b"PK\x03\x04zip-bytes" * 20
    _upload(w, req, "zip", data)
    assert _status(w, req.id) == RequestStatus.READY
    with w.factory() as db:
        notes = {n.template: n for n in db.scalars(select(Notification))}
    link, sms = notes["email.release_link"], notes["sms.release_pin"]
    assert link.recipient == "grefa@just.example.ro" and sms.recipient == "+40722123456"
    path, pin = link.params["path"], sms.params["pin"]
    assert path.startswith("/r/") and "Marinescu" not in str(link.params)
    token = path.removeprefix("/r/")

    recipient = make_client()
    page = recipient.get(path)
    assert page.status_code == 200 and req.number in page.text
    assert recipient.get(f"{path}/pack").status_code == 404  # not before the PIN
    assert recipient.get(f"{path}/files", follow_redirects=False).status_code == 303
    assert recipient.get("/r/not-a-token").status_code == 404
    csrf_r = page.text.split('name="csrf" value="')[1].split('"')[0]
    assert (
        recipient.post(
            path, data={"csrf": csrf_r, "pin": "000000" if pin != "000000" else "111111"}
        ).status_code
        == 400
    )
    r = recipient.post(path, data={"csrf": csrf_r, "pin": pin}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith(f"/r/{token}/files")
    files_page = recipient.get(f"{path}/files")
    assert files_page.status_code == 200 and "Spitalul Județean Cluj" in files_page.text
    got = recipient.get(f"{path}/pack")
    assert got.status_code == 200 and got.content == data
    with w.factory() as db:
        assert db.scalars(select(AuditLog).where(AuditLog.action == "release.download")).one()

    # Another browser with the link but without the PIN gets nothing.
    other = make_client()
    assert other.get(f"{path}/pack").status_code == 404

    # A hold placed after the decision stops the download.
    with w.factory.begin() as db:
        db.add(StudyHold(study_id=w.studies["DX"], reason="sigiliu", placed_by=rel.created_by))
    assert recipient.get(f"{path}/pack").status_code == 404
    with w.factory.begin() as db:
        for h in db.scalars(select(StudyHold)):
            db.delete(h)

    # Five wrong PINs lock the link; the officer issues a new PIN to read over the phone.
    third = make_client()
    page = third.get(path)
    c3 = page.text.split('name="csrf" value="')[1].split('"')[0]
    wrong = "123456" if pin != "123456" else "654321"
    for _ in range(thirdparty.MAX_PIN_ATTEMPTS):
        third.post(path, data={"csrf": c3, "pin": wrong})
    assert third.post(path, data={"csrf": c3, "pin": pin}).status_code == 403
    r = officer.post(f"/releases/{rel.id}/pin", data={"csrf": csrf})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    fresh = r.text.split('class="pt-code">')[1].split("<")[0].strip()
    assert third.post(path, data={"csrf": c3, "pin": fresh}, follow_redirects=False).status_code == 303
    assert third.get(f"{path}/pack").status_code == 200


def test_desk_media_release(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    officer, csrf, _ = _staff(make_client, db_factory, clock, "officer", [Role.RELEASE_OFFICER])
    form = _form(w, csrf, recipient_kind="doctor", delivery="cd", email="", phone="", legal_basis="consent")
    assert _create(officer, w, form).status_code == 303  # type: ignore[attr-defined]
    req = _only_request(w.factory)
    rel = _release(w)
    assert req.wants_iso and not req.wants_pack
    iso = b"CD001" * 40
    _upload(w, req, "iso", iso)
    with w.factory() as db:
        assert not db.scalars(select(Notification).where(Notification.template.like("%release%"))).all()
    got = officer.get(f"/releases/{rel.id}/media/iso")
    assert got.status_code == 200 and got.content == iso
    r = officer.post(f"/releases/{rel.id}/delivered", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and _status(w, req.id) == RequestStatus.DELIVERED


def test_confidential_release_is_left_out_of_the_history(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    officer, csrf, _ = _staff(make_client, db_factory, clock, "officer", [Role.RELEASE_OFFICER])
    open_form = _form(w, csrf, recipient_kind="hospital", institution="Spitalul Județean Cluj")
    assert _create(officer, w, open_form).status_code == 303  # type: ignore[attr-defined]
    history = w.public.get(f"/patients/{w.patient_id}/history")
    assert history.status_code == 200
    shown = history.text.count("history.action.release.create") + history.text.count(
        "Eliberare către o instituție"
    )
    assert shown == 1

    secret_form = _form(w, csrf, recipient_kind="insurer", institution="CNAS", confidential="1")
    assert _create(officer, w, secret_form).status_code == 303  # type: ignore[attr-defined]
    history = w.public.get(f"/patients/{w.patient_id}/history")
    shown = history.text.count("history.action.release.create") + history.text.count(
        "Eliberare către o instituție"
    )
    assert shown == 1
