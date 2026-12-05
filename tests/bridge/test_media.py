from __future__ import annotations

import copy
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
from pydicom import dcmread, examples

from airlock.bridge.dicom import match, media, preview, provenance
from tests.bridge.fake_pacs import synthetic_study


def test_fileset_with_dicomdir(tmp_path: Path) -> None:
    dicomdir = media.build_fileset(synthetic_study(), tmp_path / "pack")
    ds = dcmread(dicomdir)
    types = [r.DirectoryRecordType for r in ds.DirectoryRecordSequence]
    assert types.count("PATIENT") == 1 and types.count("STUDY") == 1
    assert types.count("SERIES") == 2 and types.count("IMAGE") == 2
    names = [p.name for p in (tmp_path / "pack").rglob("*") if p.is_file()]
    assert all(len(n) <= 8 and n == n.upper() for n in names)


def test_fileset_accepts_empty_type_2_elements(tmp_path: Path) -> None:
    """Real PACS data often has an empty Study ID (or Series Number): the pack must still build,
    and the instance files are written untouched."""
    study = synthetic_study()
    for ds in study:
        ds.StudyID = ""
        ds.StudyTime = ""
        ds.SeriesNumber = None
        ds.InstanceNumber = None
    dicomdir = media.build_fileset(study, tmp_path / "pack")
    ds = dcmread(dicomdir)
    records = {r.DirectoryRecordType: r for r in ds.DirectoryRecordSequence}
    assert records["STUDY"].StudyID == "" and records["SERIES"].Modality
    copies = [p for p in (tmp_path / "pack").rglob("*") if p.is_file() and p.name != "DICOMDIR"]
    assert len(copies) == 2 and all(dcmread(p).StudyID == "" for p in copies)


def test_strict_record_creators_are_restored(tmp_path: Path) -> None:
    from pydicom import fileset

    before = dict(fileset.DIRECTORY_RECORDERS)
    media.build_fileset(synthetic_study(), tmp_path / "pack")
    assert before == fileset.DIRECTORY_RECORDERS


def test_jpeg2000_lossless_is_lossless() -> None:
    ds = copy.deepcopy(examples.ct)
    assert media.compress_lossless(ds)
    assert ds.file_meta.TransferSyntaxUID.is_compressed
    assert np.array_equal(ds.pixel_array, examples.ct.pixel_array)
    assert not media.compress_lossless(ds)  # already compressed: untouched


def test_preview_grey_and_monochrome1() -> None:
    ds = copy.deepcopy(examples.ct)
    image = preview.frames(ds)[0]
    assert image.mode == "L" and image.size == (128, 128)
    ds.PhotometricInterpretation = "MONOCHROME1"
    inverted = preview.frames(ds)[0]
    diff = np.asarray(inverted, dtype=int) - (255 - np.asarray(image, dtype=int))
    assert np.abs(diff).max() <= 1  # rounding at .5 only


def test_preview_colour_and_size_limit() -> None:
    image = preview.frames(examples.palette_color, max_size=256)[0]
    assert image.mode == "RGB" and max(image.size) == 256
    assert preview.webp(image)[:4] == b"RIFF"


def test_render_series_orders_and_limits(tmp_path: Path) -> None:
    paths = []
    for i, z in enumerate((30.0, 10.0, 20.0)):
        ds = copy.deepcopy(examples.ct)
        ds.ImageOrientationPatient = [1, 0, 0, 0, 1, 0]
        ds.ImagePositionPatient = [0, 0, z]
        ds.InstanceNumber = i + 1
        path = tmp_path / f"{i}.dcm"
        ds.save_as(path)
        paths.append(path)
    out = preview.render_series(paths, tmp_path / "out", max_frames=2)
    assert out.frames == 2 and (out.width, out.height) == (128, 128)
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["0000.webp", "0001.webp"]


def test_provenance_mark_is_idempotent() -> None:
    ds = copy.deepcopy(examples.ct)
    ds.StudyDescription = "RM coloana lombara"
    when = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)
    provenance.mark(ds, provenance.Source.PROVIDER, "u-1", when)
    provenance.mark(ds, provenance.Source.PROVIDER, "u-1", when)
    assert ds.StudyDescription == "EXT-PRV RM coloana lombara"
    assert provenance.read_mark(ds) == ("PROVIDER", "u-1", "20261203100000+0000")


def test_name_normalisation_and_match() -> None:
    assert match.normalise_name("Mărginean-Ţuţu^Ana  Maria") == "MARGINEAN TUTU ANA MARIA"
    assert match.normalise_name("ştefan") == match.normalise_name("Ștefan") == "STEFAN"
    ds = synthetic_study()[0]
    expected = match.Expected(patient_id=None, family="Marinescu", given="Matei", birth_date="20160411")
    assert match.match(ds, expected).exact
    wrong = match.Expected(patient_id=None, family="Marinescu", given="Ilinca", birth_date="20200902")
    assert match.match(ds, wrong).differences == ("given_name", "birth_date")
