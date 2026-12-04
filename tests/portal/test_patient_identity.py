"""The patient is the person, identified by the CNP hash; Hipocrate ids are only aliases (SPEC D95)."""

from __future__ import annotations

from datetime import date

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge.identity import cnp_hash
from airlock.config import BridgeSettings
from airlock.portal.models import Patient, PatientKey, Study
from airlock.portal.services import catalog
from airlock.portal.services.patients import patient_by_key
from airlock.shared.bridge_protocol import CatalogPatient, CatalogStudy, CatalogUpdate

H1, H2 = "a" * 64, "b" * 64


def _update(
    key: str, cnp: str | None, studies: list[CatalogStudy], *, snapshot: bool = True
) -> CatalogUpdate:
    return CatalogUpdate(
        patient=CatalogPatient(
            hospital_key=key, cnp_hash=cnp, display_name="Ana Pop", birth_date=date(2012, 1, 5), sex="F"
        ),
        studies=studies,
        snapshot=snapshot,
    )


def _study(uid: str, accession: str | None = None) -> CatalogStudy:
    return CatalogStudy(
        study_uid=uid,
        accession=accession,
        study_date=date(2026, 11, 27),
        modality="CT",
        complete=True,
        report_status="none",
    )


def _apply(db_factory: sessionmaker[Session], update: CatalogUpdate) -> None:
    with db_factory.begin() as db:
        catalog.apply_update(db, update, actor="bridge-1")


def test_patient_first_seen_without_cnp_gets_the_hash_later(db_factory: sessionmaker[Session]) -> None:
    _apply(db_factory, _update("K1", None, [_study("1.1")]))
    _apply(db_factory, _update("K1", H1, [_study("1.1")]))
    with db_factory() as db:
        (patient,) = db.scalars(select(Patient)).all()
        assert patient.cnp_hash == H1 and patient.hospital_key == "K1"


def test_second_hipocrate_id_of_the_same_person_is_an_alias(db_factory: sessionmaker[Session]) -> None:
    _apply(db_factory, _update("K1", H1, [_study("1.1", "100")]))
    _apply(db_factory, _update("K2", H1, [_study("1.1"), _study("1.2", "200")]))
    with db_factory() as db:
        (patient,) = db.scalars(select(Patient)).all()
        assert {k.hospital_key for k in db.scalars(select(PatientKey))} == {"K1", "K2"}
        assert patient_by_key(db, "K2") == patient
        studies = {s.study_uid: s for s in db.scalars(select(Study))}
        # K2 lists the PACS study K1 matched to a request without one: K1's request stands
        assert studies["1.1"].accession == "100" and studies["1.1"].source_key == "K1"
        assert studies["1.2"].accession == "200" and studies["1.2"].source_key == "K2"


def test_snapshot_of_one_id_leaves_the_other_ids_studies(db_factory: sessionmaker[Session]) -> None:
    _apply(db_factory, _update("K1", H1, [_study("1.1", "100")]))
    _apply(db_factory, _update("K2", H1, [_study("1.2", "200")]))
    _apply(db_factory, _update("K1", H1, [_study("1.1", "100")]))  # K1's snapshot does not list 1.2
    with db_factory() as db:
        withdrawn = {s.study_uid: s.withdrawn_at is not None for s in db.scalars(select(Study))}
        assert withdrawn == {"1.1": False, "1.2": False}
    _apply(db_factory, _update("K2", H1, []))  # K2's own study is gone from the PACS
    with db_factory() as db:
        withdrawn = {s.study_uid: s.withdrawn_at is not None for s in db.scalars(select(Study))}
        assert withdrawn == {"1.1": False, "1.2": True}


def test_two_existing_patients_found_to_be_one_are_merged(db_factory: sessionmaker[Session]) -> None:
    _apply(db_factory, _update("K1", None, [_study("1.1", "100")]))  # no CNP at presentation
    _apply(db_factory, _update("K2", H1, [_study("1.2", "200")]))  # registered again, with the CNP
    with db_factory() as db:
        assert len(db.scalars(select(Patient)).all()) == 2
    _apply(db_factory, _update("K1", H1, [_study("1.1", "100")]))  # K1 now carries the CNP
    with db_factory() as db:
        (patient,) = db.scalars(select(Patient)).all()
        assert patient.cnp_hash == H1
        assert {k.hospital_key for k in db.scalars(select(PatientKey))} == {"K1", "K2"}
        assert {(s.study_uid, s.source_key, s.patient_id) for s in db.scalars(select(Study))} == {
            ("1.1", "K1", patient.id),
            ("1.2", "K2", patient.id),
        }
        assert set(catalog.patient_keys_with_open_grants(db)) == set()  # no grants yet


def test_cnp_hash_is_keyed_and_needs_the_key() -> None:
    import base64

    key = base64.b64encode(b"k" * 32).decode()
    on = BridgeSettings(cnp_hash_key=key)  # type: ignore[arg-type]
    a, b = cnp_hash(on, "5160411400129"), cnp_hash(on, "5160411400130")
    assert a and b and a != b and len(a) == 64 and a == cnp_hash(on, "5160411400129")
    other = BridgeSettings(cnp_hash_key=base64.b64encode(b"z" * 32).decode())  # type: ignore[arg-type]
    assert cnp_hash(other, "5160411400129") != a
    assert cnp_hash(BridgeSettings(), "5160411400129") is None and cnp_hash(on, None) is None
    with pytest.raises(ValueError):
        cnp_hash(BridgeSettings(cnp_hash_key="not base64!"), "5160411400129")  # type: ignore[arg-type]
