"""HippoBridge client against the fake (same routes and shapes as the real one, SPEC D90-D92)."""

from __future__ import annotations

from datetime import date, datetime

import pytest

from airlock.bridge.hippo import Exam, HippoClient, HippoError, Report, match_exam, match_studies
from tests.bridge.fake_hippo import FakeHippo, FakeReport

KEY, CNP = "421000000000001", "5160411400129"


def _client(fake: FakeHippo) -> HippoClient:
    return HippoClient(fake.client(), fake.settings())


@pytest.fixture
def fake() -> FakeHippo:
    f = FakeHippo()
    f.add_patient(KEY, "Marinescu", "Matei", "2016-04-11", cnp=CNP)
    return f


def _exam(rid: str, kind: str, ordered: str, performed: str | None, **kw: object) -> Exam:
    defaults: dict[str, object] = {
        "title": "X",
        "cancelled": False,
        "reports": (Report("X", "text", datetime(2026, 1, 1)),),
        "toggles": (True,),
    }
    defaults.update(kw)
    return Exam(
        request_id=rid,
        kind=kind,
        ordered=date.fromisoformat(ordered),
        performed=datetime.fromisoformat(performed) if performed else None,
        **defaults,  # type: ignore[arg-type]
    )


def test_patient_by_key_and_by_cnp(fake: FakeHippo) -> None:
    c = _client(fake)
    p = c.patient(KEY)
    assert p is not None and (p.display_name, p.sex, p.cnp, p.pacs_id) == ("Matei Marinescu", "M", CNP, CNP)
    assert c.patient_by_cnp(CNP) == p
    assert c.patient("999") is None  # HippoBridge: HTTP 500 "invalid patient id"
    assert c.patient("../x") is None and c.patient_by_cnp("123") is None
    assert c.patient_by_cnp("2990101400010") is None


def test_patient_without_cnp_is_filed_under_the_key(fake: FakeHippo) -> None:
    fake.add_patient("421000000000002", "Pop", "Ana", "2012-01-05", "female")
    p = _client(fake).patient("421000000000002")
    assert p is not None and p.cnp is None and p.pacs_id == "421000000000002"


def test_other_server_errors_raise(fake: FakeHippo) -> None:
    fake.fail_with = 500
    with pytest.raises(HippoError):
        _client(fake).patient(KEY)


def test_report_final_when_validated_on_the_study_page(fake: FakeHippo) -> None:
    fake.add_exam(KEY, "1", reports=[FakeReport()])
    fake.add_exam(KEY, "2", reports=[FakeReport(toggle=False)])  # cerere.asp toggle is not used
    fake.add_exam(KEY, "3", reports=[FakeReport(validated_at=None)])
    fake.add_exam(KEY, "4", reports=[])
    fake.add_exam(KEY, "5", reports=[FakeReport()], cerere_bounces=True)
    fake.add_exam(KEY, "6", kind="lab")
    c = _client(fake)
    p = c.patient(KEY)
    assert p is not None
    got = {e.request_id: (e.report_status, e.done) for e in c.exams(p)}
    assert got == {
        "1": ("final", True),
        "2": ("final", True),
        "3": ("preliminary", True),
        "4": ("none", True),
        "5": ("final", True),  # cerere.asp unreadable: the study page still decides
    }
    assert sum("/request/5/" in u for u in fake.calls) == 2  # retried, then given up


def test_final_report_counts_as_done_without_execution_time(fake: FakeHippo) -> None:
    fake.add_exam(KEY, "1", performed=None, reports=[FakeReport()])
    fake.add_exam(KEY, "2", performed=None, reports=[FakeReport(validated_at=None)])
    fake.add_exam(KEY, "3", reports=[FakeReport()], cancelled=True)
    c = _client(fake)
    p = c.patient(KEY)
    assert p is not None
    got = {e.request_id: (e.report_status, e.done) for e in c.exams(p)}
    assert got == {"1": ("final", True), "2": ("preliminary", False), "3": ("preliminary", False)}


def test_request_of_another_patient_is_refused(fake: FakeHippo) -> None:
    exam = fake.add_exam(KEY, "1", reports=[FakeReport()])
    c = _client(fake)
    p = c.patient(KEY)
    assert p is not None
    exam.patient = "421000000000002"  # the request's pages name someone else
    with pytest.raises(HippoError, match="another patient"):
        c._raw("study/1", p)


def test_matching_by_modality_and_day() -> None:
    ct_done = _exam("1", "ct", "2026-12-02", "2026-12-03T10:30")
    ct_open = _exam("2", "ct", "2026-12-03", None, reports=(), toggles=())
    mr = _exam("3", "irm", "2026-12-03", "2026-12-04T09:18")
    exams = [ct_done, ct_open, mr]
    # a performed request claims the study before one that is not (yet) performed
    assert match_exam(exams, date(2026, 12, 3), ["CT", "SR"]) is ct_done
    assert match_exam(exams, date(2026, 12, 4), ["MR"]) is mr  # executed the day after ordering
    assert match_exam(exams, date(2026, 12, 5), ["MR"]) is None
    assert match_exam(exams, date(2026, 12, 3), ["SR"]) is None  # no imaging modality
    assert match_exam(exams, date(2026, 12, 3), ["US"]) is None
    twin = _exam("4", "ct", "2026-12-03", "2026-12-03T11:00")
    assert match_exam([*exams, twin], date(2026, 12, 3), ["CT"]) is None  # ambiguous: no report
    gone = _exam("5", "irm", "2026-12-04", None, cancelled=True)
    assert match_exam([gone], date(2026, 12, 4), ["MR"]) is None


def test_report_pdf_only_when_final(fake: FakeHippo) -> None:
    fake.add_exam(KEY, "1", reports=[FakeReport(text="Fără modificări; țesuturi și oase normale.")])
    fake.add_exam(KEY, "2", reports=[FakeReport(validated_at=None)])
    c = _client(fake)
    p = c.patient(KEY)
    assert p is not None
    pdf = c.report_pdf(p, "1")
    assert pdf is not None and pdf.startswith(b"%PDF-") and len(pdf) > 1000
    assert c.report_pdf(p, "2") is None and c.report_pdf(p, "9") is None


def test_one_request_never_claims_two_studies() -> None:
    """Two CTs on one day; the second request has no execution time yet. Matched one by one,
    both studies would take the first request and its report: both are held instead."""
    first = _exam("1", "ct", "2026-12-02", "2026-12-03T10:30")
    second = _exam("2", "ct", "2026-12-03", None, reports=(), toggles=())
    mr = _exam("3", "irm", "2026-12-03", "2026-12-03T12:00")
    day = date(2026, 12, 3)
    got = match_studies([first, second, mr], [("a", day, ["CT"]), ("b", day, ["CT"]), ("c", day, ["MR"])])
    assert got == {"c": mr}


def test_request_without_execution_time_covers_until_validation() -> None:
    old = _exam("1", "irm", "2026-03-10", None, reports=(Report("X", "t", datetime(2026, 3, 14, 9)),))
    assert match_exam([old], date(2026, 3, 13), ["MR"]) is old
    assert match_exam([old], date(2026, 3, 15), ["MR"]) is None
