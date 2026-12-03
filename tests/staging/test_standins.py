"""M10c: the synthetic roster and the HippoBridge and PACS stand-ins, driven by the real
bridge clients over real sockets, and one catalogue refresh end to end."""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterator
from datetime import date
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pydicom import dcmread
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge.api import BridgeApi, HmacAuth
from airlock.bridge.dicom.pacs import PacsClient
from airlock.bridge.handlers.context import BridgeContext
from airlock.bridge.hippo import HippoClient, HippoError, http_client
from airlock.bridge.state import BridgeState
from airlock.bridge.worker import HANDLERS, Worker
from airlock.config import BridgeSettings, HippoSettings, PacsSettings, Vhost
from airlock.portal.models import Patient, Study
from airlock.portal.services.uploads import cnp_valid
from airlock.shared import jobs
from airlock.staging import __main__ as staging_cli
from airlock.staging.fhir import (
    ACCESSION_SYSTEM,
    CNP_SYSTEM,
    PATIENT_SYSTEM,
    FhirStore,
    make_server,
    serve_in_thread,
)
from airlock.staging.pacs import PacsStandIn
from airlock.staging.synthetic import roster
from tests.bridge.test_sync_e2e import Clock, nginx
from tests.conftest import BRIDGE_KEY, BRIDGE_KEY_ID

TODAY = date(2026, 12, 3)
PEOPLE = roster(8, seed=7, today=TODAY)


def test_roster_is_deterministic_and_plausible() -> None:
    assert roster(8, seed=7, today=TODAY) == PEOPLE
    assert roster(8, seed=8, today=TODAY) != PEOPLE
    many = roster(60, today=TODAY)
    assert len({p.key for p in many}) == 60 and all(p.key.startswith("SYN") for p in many)
    assert all(cnp_valid(p.cnp) for p in many)
    for p in many:
        assert (p.parent is not None) == (p.age(TODAY) < 18)
        if p.parent:
            assert p.parent.phone.startswith("+40700000")
        assert p.studies and all(p.birth < s.when <= TODAY for s in p.studies)
    assert any(s.when.year <= TODAY.year - 6 for p in many for s in p.studies)  # outside the window
    uids = [s.uid for p in many for s in p.studies]
    assert len(set(uids)) == len(uids) and all(len(u) <= 64 for u in uids)


def test_roster_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert staging_cli.main(["roster", "--count", "3", "--today", "2026-12-03"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("hospital_key,patient,birth")
    assert len(lines) == 1 + sum(len(p.studies) for p in roster(3, today=TODAY))


@pytest.fixture
def hippo() -> Iterator[HippoSettings]:
    store = FhirStore(PEOPLE, page_size=2)  # small pages: paging is exercised
    server = make_server(store, port=0, token="staging-token")
    serve_in_thread(server)
    port = server.server_address[1]
    yield HippoSettings(
        base_url=f"http://127.0.0.1:{port}/fhir",
        token=SecretStr("staging-token"),
        patient_identifier_system=PATIENT_SYSTEM,
        accession_identifier_system=ACCESSION_SYSTEM,
        cnp_identifier_system=CNP_SYSTEM,
    )
    server.shutdown()
    server.server_close()


def test_fhir_stand_in(hippo: HippoSettings) -> None:
    client = HippoClient(http_client(hippo), hippo)
    person = max(PEOPLE, key=lambda p: len(p.studies))
    info = client.patient(person.key)
    assert info is not None
    assert (info.display_name, info.birth_date, info.cnp) == (person.display, person.birth, person.cnp)
    assert client.patient("SYN9999999") is None
    by_cnp = client.patient_by_cnp(person.cnp)
    assert by_cnp is not None and by_cnp.hospital_key == person.key

    statuses = client.report_status(info)
    assert statuses == {s.accession: s.report for s in person.studies if s.report != "none"}
    assert client.orders_completed(info) == {s.accession for s in person.studies if s.order_done}
    for s in person.studies:
        pdf = client.report_pdf(info, s.accession)
        if s.report == "final":
            assert pdf is not None and pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")
            assert person.key.encode() in pdf
        else:
            assert pdf is None

    wrong = hippo.model_copy(update={"token": SecretStr("nope")})
    with pytest.raises(HippoError, match="401"):
        HippoClient(http_client(wrong), wrong).patient(person.key)


def test_next_link_must_stay_on_the_gateway() -> None:
    settings = HippoSettings(base_url="https://hippo.test/fhir", patient_identifier_system="s")

    def handler(request: httpx.Request) -> httpx.Response:
        bundle = {
            "resourceType": "Bundle",
            "entry": [],
            "link": [{"relation": "next", "url": "https://elsewhere.test/fhir/Patient?page=2"}],
        }
        return httpx.Response(200, json=bundle)

    http = httpx.Client(base_url="https://hippo.test/fhir/", transport=httpx.MockTransport(handler))
    with pytest.raises(HippoError, match="leaves the gateway"):
        HippoClient(http, settings).patient("X")


@pytest.fixture
def pacs(tmp_path: Path) -> Iterator[tuple[PacsStandIn, PacsSettings]]:
    stand_in = PacsStandIn(PEOPLE, store_dir=tmp_path / "stored")
    port = stand_in.start(port=0)
    yield (
        stand_in,
        PacsSettings(
            host="127.0.0.1",
            port=port,
            called_aet="STAGINGPACS",
            calling_aet="AIRLOCKTEST",
            acse_timeout=5,
            dimse_timeout=10,
            network_timeout=10,
        ),
    )
    stand_in.stop()


def test_pacs_stand_in(pacs: tuple[PacsStandIn, PacsSettings], tmp_path: Path) -> None:
    stand_in, settings = pacs
    client = PacsClient(settings)
    client.echo()
    person = PEOPLE[0]
    hits = {h.study_uid: h for h in client.find_studies(patient_id=person.key)}
    assert set(hits) == {s.uid for s in person.studies}
    study = person.studies[-1]
    assert hits[study.uid].accession == study.accession
    assert (
        tuple(hits[study.uid].modalities) == (study.modality,)
        and hits[study.uid].instances == study.instances
    )

    result = client.get_study(study.uid, tmp_path / "get")
    assert result.complete and len(result.files) == study.instances
    first = dcmread(result.files[0])
    assert (first.PatientID, first.InstitutionName) == (person.key, "SYNTHETIC")

    # an import lands in the PACS and on disk
    copy_ = dcmread(result.files[0])
    copy_.SOPInstanceUID = copy_.file_meta.MediaStorageSOPInstanceUID = f"{study.uid}.9.1"
    path = tmp_path / "import.dcm"
    copy_.save_as(path, enforce_file_format=True)
    before = len(stand_in.instances)
    assert client.store([path]).sent == 1
    assert len(stand_in.instances) == before + 1
    assert (tmp_path / "stored" / f"{study.uid}.9.1.dcm").exists()
    assert client.find_studies(patient_id=person.key)[0].study_uid in hits


def test_catalogue_refresh_against_the_stand_ins(
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    hippo: HippoSettings,
    pacs: tuple[PacsStandIn, PacsSettings],
    tmp_path: Path,
) -> None:
    _stand_in, pacs_settings = pacs
    settings = BridgeSettings(
        worker_name="bridge-staging",
        hmac_key_id=BRIDGE_KEY_ID,
        hmac_key=SecretStr(base64.b64encode(BRIDGE_KEY).decode()),
        metrics_textfile=tmp_path / "airlock.prom",
        work_dir=tmp_path / "work",
        pacs=pacs_settings,
        hippo=hippo,
    )
    http = httpx.Client(
        base_url="https://bridge.portal.test",
        transport=nginx(make_client(vhost=Vhost.BRIDGEAPI)),
        auth=HmacAuth(BRIDGE_KEY_ID, BRIDGE_KEY),
    )
    ctx = BridgeContext(
        settings=settings,
        api=BridgeApi(http, "bridge-staging"),
        pacs=PacsClient(pacs_settings),
        hippo=HippoClient(http_client(hippo), hippo),
        state=BridgeState.open(tmp_path / "state.sqlite"),
        clock=Clock(),
    )
    worker = Worker(ctx, {t: h for t, h in HANDLERS.items() if t.value.startswith("catalog.")})
    person = PEOPLE[1]
    with db_factory.begin() as db:
        jobs.enqueue(db, "catalog.refresh", {"hospital_key": person.key})
    assert worker.run_once() == 1
    assert worker.counts["done"] == 1, worker.counts
    with db_factory() as db:
        patient = db.scalars(select(Patient)).one()
        assert (patient.hospital_key, patient.display_name, patient.birth_date) == (
            person.key,
            person.display,
            person.birth,
        )
        studies = {s.study_uid: s for s in db.scalars(select(Study))}
    assert set(studies) == {s.uid for s in person.studies}
    for s in person.studies:
        assert studies[s.uid].report_status == s.report
        assert studies[s.uid].accession == s.accession
