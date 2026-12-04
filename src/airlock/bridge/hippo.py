"""HippoBridge client: the FHIR R4 front of the Hipocrate HIS (SPEC D21, D90).

Read-only and narrow. What the bridge uses, as HippoBridge serves it:

* ``GET Patient/{id}``: the patient by hospital key (the Hipocrate patient id);
* ``GET Patient?q={cnp}``: the patient by national ID; one match is a ``Patient``, several a
  ``Bundle``, none an ``OperationOutcome``;
* ``GET ServiceRequest?patient={id}``: the patient's requests, imaging and lab;
* ``GET ServiceRequest/{id}``: one request (its ordering time);
* ``GET DiagnosticReport/{id}``: the request's state and reports. ``status`` is HippoBridge's
  own, from the performed date and the validator: ``registered`` (not performed),
  ``preliminary`` (performed without text, or text not validated), ``partial`` (some studies
  validated), ``final`` (all validated), ``cancelled`` or ``entered-in-error`` (void).
  ``effectiveDateTime`` (the performed date when known; study, request or check-in date
  otherwise) is omitted while ``registered``; ``presentedForm`` holds the
  reports (text, validation date, validator) and is absent without one.

Only ``/fhir`` endpoints: HippoBridge's raw ``/api`` routes are not for external clients.

A report is final when HippoBridge says so (SPEC D92). Nothing here reads the worklist
(``Schedule``): it only reflects the moment and says nothing about past requests.

Hipocrate has no accession number shared with the PACS and no report PDF. A PACS study is
matched to its request by CNP, modality and day (SPEC D91, ``match_exam``); the bridge
renders the validated report text as a PDF (SPEC D92, ``bridge/report_pdf.py``).
Anything unexpected fails loudly.
"""

from __future__ import annotations

import logging
import ssl
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any

import httpx

from airlock.config import HippoSettings

log = logging.getLogger(__name__)

MAX_PAGES = 20

# Hipocrate exam kinds (ServiceRequest.code.coding[0].code) → the DICOM modalities of their studies.
KIND_MODALITIES: dict[str, frozenset[str]] = {
    "radio": frozenset({"CR", "DX", "MG"}),
    "ct": frozenset({"CT"}),
    "irm": frozenset({"MR"}),
    "eco": frozenset({"US"}),
    "fluoro": frozenset({"RF", "XA"}),
    "rads": frozenset({"XA", "RF"}),
    "lac": frozenset({"XA"}),
}
# Objects that come with a study but say nothing about what was examined.
NON_IMAGING = frozenset({"SR", "PR", "KO", "OT", "DOC", "REG", "SEG"})
BOUNCED = "session bounced"
# DiagnosticReport.status: registered (not performed), preliminary (performed, no text yet),
# partial, final (result text), cancelled, entered-in-error.
PERFORMED = frozenset({"preliminary", "partial", "final"})
VOID = frozenset({"cancelled", "entered-in-error"})


class HippoError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class PatientInfo:
    fhir_id: str
    hospital_key: str
    display_name: str
    birth_date: date
    sex: str | None
    family: str = ""
    given: str = ""
    cnp: str | None = None  # national ID: compared on the bridge only, never sent to the portal

    @property
    def pacs_id(self) -> str:
        """The PatientID the hospital PACS files this patient under: the CNP when there is one."""
        return self.cnp or self.hospital_key


@dataclass(frozen=True, slots=True)
class Report:
    label: str
    text: str
    validated_at: datetime | None  # study page: validation date
    validator: str = ""


@dataclass(frozen=True, slots=True)
class Exam:
    """One imaging request in Hipocrate, with what the bridge needs to gate a release."""

    request_id: str
    kind: str  # radio | ct | irm | eco | …
    title: str
    ordered: date
    performed: datetime | None  # effectiveDateTime; absent while registered
    reports: tuple[Report, ...]
    status: str = "registered"  # DiagnosticReport.status (see PERFORMED, VOID)

    @property
    def modalities(self) -> frozenset[str]:
        return KIND_MODALITIES[self.kind]

    @property
    def done(self) -> bool:
        """The RIS considers the exam completed: HippoBridge no longer says ``registered``."""
        return self.status in PERFORMED

    @property
    def cancelled(self) -> bool:
        return self.status in VOID

    @property
    def report_status(self) -> str:
        """none | preliminary | final from HippoBridge's ``DiagnosticReport.status`` (SPEC D92):
        only ``final`` is final; ``partial`` is still preliminary."""
        if self.status == "final":
            return "final"
        return "preliminary" if self.status in PERFORMED else "none"

    def covers(self, day: date) -> bool:
        """A study on ``day`` can belong to this request: between ordering and execution, or,
        without an execution time (older requests), the report's validation."""
        if self.performed:
            last = self.performed.date()
        else:
            last = max((r.validated_at.date() for r in self.reports if r.validated_at), default=self.ordered)
        return self.ordered <= day <= last


def match_exam(exams: Iterable[Exam], study_date: date, modalities: Iterable[str]) -> Exam | None:
    """The one imaging request a PACS study can belong to, or None when none or several fit
    (SPEC D91). A cancelled request never matches; a performed request is preferred."""
    imaging = set(modalities) - NON_IMAGING
    if not imaging:
        return None
    found = [e for e in exams if not e.cancelled and e.modalities & imaging and e.covers(study_date)]
    # A study exists, so it was performed: a request marked performed claims it first; one
    # not (yet) marked performed only when no performed request fits.
    performed = [e for e in found if e.performed is not None]
    pool = performed or found
    return pool[0] if len(pool) == 1 else None


def match_studies(
    exams: Iterable[Exam], studies: Iterable[tuple[str, date, Iterable[str]]]
) -> dict[str, Exam]:
    """study UID → its request, for all of a patient's studies at once (SPEC D91). A request
    that more than one study would claim is given to none of them: two CTs on one day must
    never share one report, so both are held until someone looks."""
    exams = list(exams)
    picked = {uid: match_exam(exams, day, mods) for uid, day, mods in studies}
    claims: dict[str, int] = {}
    for e in picked.values():
        if e is not None:
            claims[e.request_id] = claims.get(e.request_id, 0) + 1
    return {uid: e for uid, e in picked.items() if e is not None and claims[e.request_id] == 1}


def http_client(settings: HippoSettings) -> httpx.Client:
    headers = {"accept": "application/fhir+json, application/json", "user-agent": "airlock-bridge"}
    auth: httpx.BasicAuth | None = None
    token = settings.token.get_secret_value()
    if settings.username:
        auth = httpx.BasicAuth(settings.username, settings.password.get_secret_value())
    elif token:
        headers["authorization"] = f"Bearer {token}"
    verify = ssl.create_default_context(cafile=str(settings.ca_file) if settings.ca_file else None)
    return httpx.Client(
        trust_env=False,  # internal service: no environment proxies
        base_url=settings.base_url.rstrip("/") + "/",
        headers=headers,
        auth=auth,
        verify=verify,
        timeout=settings.timeout,
        follow_redirects=False,
    )


def _name_parts(resource: dict[str, Any]) -> tuple[str, str]:
    names = resource.get("name") or []
    official = next((n for n in names if n.get("use") == "official"), names[0] if names else {})
    return str(official.get("family", "") or "").strip(), " ".join(official.get("given", []) or []).strip()


def _datetime(value: Any) -> datetime | None:
    text = str(value or "").strip().replace(" ", "T")
    if not text:
        return None
    try:
        return datetime.fromisoformat(text[:16])
    except ValueError as exc:
        raise HippoError(f"HippoBridge: unreadable date {text[:20]!r}") from exc


class HippoClient:
    def __init__(self, client: httpx.Client, settings: HippoSettings) -> None:
        self.http, self.s = client, settings

    # -- transport -------------------------------------------------------------------------------

    def _get(
        self, url: str, params: dict[str, str] | None = None, *, unknown: str = "", missing: bool = False
    ) -> dict[str, Any]:
        """JSON from HippoBridge; a bounced Hipocrate session is retried, anything else raises.
        ``unknown``: the error text HippoBridge gives (HTTP 500) when the thing asked for does
        not exist; that OperationOutcome is returned instead of raising. ``missing``: an HTTP 404
        OperationOutcome is returned too."""
        for _ in range(max(1, self.s.retries)):
            r = self.http.get(url, params=params)
            if unknown and r.status_code in (404, 500) and unknown in r.text:
                body = r.json()
                if isinstance(body, dict) and body.get("resourceType") == "OperationOutcome":
                    return body
            if missing and r.status_code == 404 and "OperationOutcome" in r.text:
                return dict(r.json())
            if r.status_code == 503 and BOUNCED in r.text:
                continue
            if r.status_code != 200:
                raise HippoError(f"HippoBridge {url.split('?')[0]}: HTTP {r.status_code}")
            body = r.json()
            if not isinstance(body, dict):
                raise HippoError(f"HippoBridge {url}: not a JSON object")
            if body.get("status") == "error" and BOUNCED in str(body.get("message", "")):
                continue
            return body
        raise HippoError(f"HippoBridge {url.split('?')[0]}: Hipocrate session keeps bouncing")

    def _search(
        self, resource: str, params: dict[str, str], *, url: str | None = None
    ) -> Iterator[dict[str, Any]]:
        url = url or resource
        query: dict[str, str] | None = params
        for _ in range(MAX_PAGES):
            if url is None:
                return
            bundle = self._get(url, query)
            if bundle.get("resourceType") != "Bundle":
                raise HippoError(f"HippoBridge {resource}: not a Bundle")
            for entry in bundle.get("entry", []):
                res = entry.get("resource") or {}
                if res.get("resourceType") == resource:
                    yield res
            url = next(
                (str(link["url"]) for link in bundle.get("link", []) if link.get("relation") == "next"), None
            )
            if url is not None and "://" in url:
                # an absolute link must stay on the gateway: the credentials go with every request
                if not url.startswith(str(self.http.base_url)):
                    raise HippoError(f"HippoBridge {resource}: next link leaves the gateway")
            elif url is not None and url.startswith("/"):
                raise HippoError(f"HippoBridge {resource}: next link outside the base path")
            query = None  # the next link carries its own query
        raise HippoError(f"HippoBridge {resource}: more than {MAX_PAGES} pages")

    # -- patients --------------------------------------------------------------------------------

    def _cnp(self, resource: dict[str, Any]) -> str | None:
        suffix = self.s.cnp_identifier_system
        if not suffix:
            return None
        for ident in resource.get("identifier", []):
            if str(ident.get("system", "")).endswith(suffix) and ident.get("value"):
                return str(ident["value"])
        return None

    def _patient_info(self, res: dict[str, Any]) -> PatientInfo:
        if not res.get("id"):
            raise HippoError("HippoBridge patient without id")
        if not res.get("birthDate"):
            raise HippoError("HippoBridge patient without birth date")
        family, given = _name_parts(res)
        return PatientInfo(
            fhir_id=str(res["id"]),
            hospital_key=str(res["id"]),
            display_name=" ".join(p for p in (given, family) if p).title(),
            birth_date=date.fromisoformat(str(res["birthDate"])[:10]),
            sex={"male": "M", "female": "F"}.get(str(res.get("gender", ""))),
            family=family,
            given=given,
            cnp=self._cnp(res),
        )

    def patient(self, hospital_key: str) -> PatientInfo | None:
        if not (hospital_key.isascii() and hospital_key.isalnum()):  # never a path
            return None
        res = self._get(f"Patient/{hospital_key}", unknown="invalid patient id")
        if res.get("resourceType") == "OperationOutcome":
            return None
        if res.get("resourceType") != "Patient":
            raise HippoError("HippoBridge Patient: unexpected resource")
        if str(res.get("id")) != hospital_key:
            raise HippoError("HippoBridge patient id does not match the query")
        return self._patient_info(res)

    def patient_by_cnp(self, cnp: str) -> PatientInfo | None:
        """The hospital patient with this national ID, if exactly one (eID, provider uploads)."""
        if not (cnp.isdigit() and len(cnp) == 13) or not self.s.cnp_identifier_system:
            return None
        res = self._get("Patient", {"q": cnp})
        if res.get("resourceType") != "Patient":  # none (OperationOutcome) or several (Bundle)
            return None
        info = self._patient_info(res)
        return info if info.cnp == cnp else None  # q= is a free-text search: insist on the CNP

    def search(self, text: str) -> tuple[list[PatientInfo], bool]:
        """Patients for staff: by Hipocrate id, CNP or name (SPEC D94). Returns the matches
        (at most what HippoBridge gives, 20) and whether the list may be cut short."""
        text = " ".join(text.split())
        if text.isdigit() and len(text) == 13:
            found = self.patient_by_cnp(text)
            return ([found] if found else []), False
        if text.isascii() and text.isalnum() and any(c.isdigit() for c in text):
            found = self.patient(text)
            return ([found] if found else []), False
        res = self._get("Patient", {"q": text})
        kind = res.get("resourceType")
        if kind == "Patient":
            return [self._patient_info(res)], False
        if kind != "Bundle":
            return [], False  # OperationOutcome: nobody
        out = []
        for entry in res.get("entry", []):
            stub = entry.get("resource") or {}
            if stub.get("resourceType") != "Patient" or not str(stub.get("id", "")).isalnum():
                continue
            out.append(self._stub_info(stub))
        return out, len(out) >= 20 or int(res.get("total") or 0) > len(out)

    @staticmethod
    def _stub_info(stub: dict[str, Any]) -> PatientInfo:
        """A name-search hit: id, full name as one text, sex, birth date; no CNP."""
        name = ((stub.get("name") or [{}])[0].get("text") or "").strip()
        born = str(stub.get("birthDate") or "")[:10]
        return PatientInfo(
            fhir_id=str(stub["id"]),
            hospital_key=str(stub["id"]),
            display_name=name.title(),
            birth_date=date.fromisoformat(born) if born else date.min,
            sex={"male": "M", "female": "F"}.get(str(stub.get("gender", ""))),
        )

    # -- requests and reports --------------------------------------------------------------------

    def _reports(self, patient: PatientInfo, request_id: str) -> dict[str, Any] | None:
        """``DiagnosticReport/{id}``: the request's reports as the study page shows them (text,
        validation date, validator) and state, checked to be this patient's; None when unknown."""
        body = self._get(f"DiagnosticReport/{request_id}", missing=True)
        if body.get("resourceType") == "OperationOutcome":
            return None  # no such request
        # a request without a report: the resource without presentedForm
        if body.get("resourceType") != "DiagnosticReport" or str(body.get("id")) != request_id:
            raise HippoError("HippoBridge DiagnosticReport: unexpected resource")
        if str((body.get("subject") or {}).get("reference", "")) != f"Patient/{patient.fhir_id}":
            raise HippoError("HippoBridge DiagnosticReport belongs to another patient")
        return body

    def exams(self, patient: PatientInfo) -> list[Exam]:
        """The patient's imaging requests (lab requests skipped), each with its reports."""
        listed = []
        for res in self._search("ServiceRequest", {"patient": patient.fhir_id}):
            coding = ((res.get("code") or {}).get("coding") or [{}])[0]
            kind = str(coding.get("code", ""))
            if kind not in KIND_MODALITIES:
                continue
            request_id = str(res.get("id", ""))
            if not request_id.isdigit():
                raise HippoError("HippoBridge ServiceRequest without a numeric id")
            ordered = _datetime(res.get("authoredOn"))
            if ordered is None:
                raise HippoError(f"HippoBridge request {request_id} without a date")
            title = str((res.get("code") or {}).get("text", "") or coding.get("display", ""))
            listed.append((request_id, kind, title, ordered))
        return [
            self._exam(rid, kind, title, ordered, self._reports(patient, rid))
            for rid, kind, title, ordered in listed
        ]

    @staticmethod
    def _exam(
        request_id: str,
        kind: str,
        title: str,
        ordered: datetime,
        report: dict[str, Any] | None,
    ) -> Exam:
        status = str((report or {}).get("status", "registered"))
        return Exam(
            request_id=request_id,
            kind=kind,
            title=title,
            ordered=ordered.date(),
            performed=_datetime((report or {}).get("effectiveDateTime")) if status in PERFORMED else None,
            reports=tuple(
                Report(
                    label=str(f.get("title", "") or ""),
                    text=str(f.get("data", "") or ""),
                    validated_at=_datetime(f.get("validation_date")),
                    validator=str(f.get("validator", "") or ""),
                )
                for f in (report or {}).get("presentedForm") or []
            ),
            status=status if status in PERFORMED | VOID else "registered",
        )

    def exam(self, patient: PatientInfo, request_id: str) -> Exam | None:
        """One request, read directly (its report and the request itself; not the whole list)."""
        if not request_id.isdigit():
            return None
        report = self._reports(patient, request_id)
        if report is None:
            return None
        forms = report.get("presentedForm") or []
        kind = next((str(f.get("type")) for f in forms if f.get("type") in KIND_MODALITIES), "")
        if not kind:
            return None  # not an imaging request with a report
        req = self._get(f"ServiceRequest/{request_id}")
        if req.get("resourceType") != "ServiceRequest" or str(req.get("id")) != request_id:
            raise HippoError("HippoBridge ServiceRequest: unexpected resource")
        owner = str(((req.get("subject") or {}).get("identifier") or {}).get("value", ""))
        if patient.cnp and owner and owner != patient.cnp:
            raise HippoError("HippoBridge ServiceRequest belongs to another patient")
        ordered = _datetime(req.get("authoredOn"))
        if ordered is None:
            return None
        return self._exam(request_id, kind, str(forms[0].get("title", "")), ordered, report)

    def report_pdf(self, patient: PatientInfo, request_id: str) -> bytes | None:
        """The validated report of one request, rendered as a PDF; None until it is final."""
        from airlock.bridge.report_pdf import render  # fpdf2 only on the bridge, only when needed

        found = self.exam(patient, request_id)
        if found is None or found.cancelled or found.report_status != "final":
            return None
        return render(patient, found, header=self.s.report_header, font=self.s.report_font)
