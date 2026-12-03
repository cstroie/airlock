from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from pydicom import dcmread

from airlock.bridge.dicom.contexts import MAX_STORAGE_CONTEXTS, storage_classes
from airlock.bridge.dicom.pacs import PacsClient, PacsError, valid_uid
from airlock.config import PacsSettings
from tests.bridge.fake_pacs import PATIENT_ID, STUDY_UID, FakePacs


@pytest.fixture
def pacs() -> Iterator[tuple[FakePacs, PacsClient]]:
    fake = FakePacs()
    settings = fake.start()
    yield fake, PacsClient(settings)
    fake.stop()


def test_echo(pacs: tuple[FakePacs, PacsClient]) -> None:
    pacs[1].echo()


def test_echo_unreachable() -> None:
    client = PacsClient(PacsSettings(host="127.0.0.1", port=1, acse_timeout=1, network_timeout=1))
    with pytest.raises(PacsError):
        client.echo()


def test_find_by_patient(pacs: tuple[FakePacs, PacsClient]) -> None:
    hits = pacs[1].find_studies(patient_id=PATIENT_ID)
    assert len(hits) == 1
    hit = hits[0]
    assert hit.study_uid == STUDY_UID
    assert hit.accession == "A26-118734"
    assert set(hit.modalities) == {"CT", "MR"}
    assert hit.series == 2 and hit.instances == 2


def test_find_refuses_unbounded_and_wildcards(pacs: tuple[FakePacs, PacsClient]) -> None:
    client = pacs[1]
    with pytest.raises(ValueError, match="unbounded"):
        client.find_studies()
    with pytest.raises(ValueError, match="wildcard"):
        client.find_studies(patient_id="P*")
    with pytest.raises(ValueError, match="wildcard"):
        client.find_studies(accession="A2?")


def test_get_study(pacs: tuple[FakePacs, PacsClient], tmp_path: Path) -> None:
    fake, client = pacs
    result = client.get_study(STUDY_UID, tmp_path / "study")
    assert result.complete
    assert result.completed == 2 and len(result.files) == 2
    received = {dcmread(f).SOPInstanceUID for f in result.files}
    assert received == {d.SOPInstanceUID for d in fake.instances}
    assert not list((tmp_path / "study").glob("*.part"))


def test_get_refuses_instances_of_another_study(pacs: tuple[FakePacs, PacsClient], tmp_path: Path) -> None:
    fake, client = pacs
    fake.rogue = True
    result = client.get_study(STUDY_UID, tmp_path / "study")
    assert result.refused == 1
    assert not result.complete
    assert len(result.files) == 2
    assert all(dcmread(f).StudyInstanceUID == STUDY_UID for f in result.files)


def test_get_rejects_bad_uid(pacs: tuple[FakePacs, PacsClient], tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        pacs[1].get_study("../../etc/passwd", tmp_path)


def test_store(pacs: tuple[FakePacs, PacsClient], tmp_path: Path) -> None:
    fake, client = pacs
    files = client.get_study(STUDY_UID, tmp_path / "study").files
    fake.stored.clear()
    result = client.store(files)
    assert result.sent == 2 and not result.failed
    assert {d.SOPInstanceUID for d in fake.stored} == {d.SOPInstanceUID for d in fake.instances}


def test_uid_validation() -> None:
    assert valid_uid("1.2.840.10008.1.1")
    for bad in ("", "1..2", "1.2.", "a.b", "1/2", "1." + "1" * 64):
        assert not valid_uid(bad)


def test_storage_context_budget() -> None:
    assert len(storage_classes()) <= MAX_STORAGE_CONTEXTS
    with pytest.raises(ValueError):
        storage_classes([f"1.2.3.{i}" for i in range(200)])
