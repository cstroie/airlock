"""A minimal HippoBridge for tests, served through httpx.MockTransport.

Same routes and response shapes as the real one (SPEC D90), synthetic data only:
``Patient/{id}`` (unknown: HTTP 500 OperationOutcome), ``Patient?q={cnp}``,
``ServiceRequest?patient={id}`` (paged Bundle), ``ServiceRequest/{id}``,
and ``DiagnosticReport/{id}`` (a bounced Hipocrate session is HTTP 503).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from airlock.config import HippoSettings

BASE = "https://hippo.test"
CNP_SYSTEM = f"{BASE}/fhir/NamingSystem/patient-cnp"
BOUNCED = "Hipocrate returned its main page instead of the requested one (session bounced); try again"


@dataclass
class FakeReport:
    text: str = "Examinare fără modificări patologice."
    validated_at: str | None = "2026-11-27T12:00:00"  # study page
    title: str = "CT CRANIU NATIV"
    validator: str = "DR. TEST RADIOLOG"


@dataclass
class FakeExam:
    request_id: str
    patient: str
    kind: str = "ct"
    ordered: str = "2026-11-27T08:00:00"
    performed: str | None = "2026-11-27 09:30"
    reports: list[FakeReport] = field(default_factory=list)

    cancelled: str | None = None  # "cancelled" or "entered-in-error"

    @property
    def status(self) -> str:
        """HippoBridge's DiagnosticReport status: registered when not performed, preliminary
        when performed without text or with text not validated, partial when some written
        studies are validated, final when all are; or the void state."""
        if self.cancelled:
            return self.cancelled
        written = [r for r in self.reports if r.text.strip()]
        if not written and not self.performed:
            return "registered"
        validated = [r for r in written if r.validated_at]
        if written and len(validated) == len(written):
            return "final"
        return "partial" if validated else "preliminary"


@dataclass
class FakeHippo:
    patients: dict[str, dict[str, Any]] = field(default_factory=dict)  # hospital key -> Patient
    exams: list[FakeExam] = field(default_factory=list)
    fail_with: int | None = None
    page_size: int = 2  # small, so paging is exercised
    calls: list[str] = field(default_factory=list)

    def settings(self) -> HippoSettings:
        return HippoSettings(base_url=f"{BASE}/fhir", username="test", password="test", retries=2)

    def client(self) -> httpx.Client:
        return httpx.Client(base_url=f"{BASE}/fhir/", transport=httpx.MockTransport(self._handle))

    def add_patient(
        self, key: str, family: str, given: str, birth: str, gender: str = "male", cnp: str | None = None
    ) -> str:
        self.patients[key] = {
            "resourceType": "Patient",
            "id": key,
            "active": True,
            "birthDate": birth,
            "gender": gender,
            "identifier": [],
            "name": [{"use": "official", "family": family.upper(), "given": [given.upper()]}],
        }
        if cnp:
            self.set_cnp(key, cnp)
        return key

    def set_cnp(self, key: str, cnp: str) -> None:
        self.patients[key]["identifier"].append({"use": "official", "system": CNP_SYSTEM, "value": cnp})

    @staticmethod
    def _full_name(p: dict[str, Any]) -> str:
        n = p["name"][0]
        return " ".join([n["family"], *n["given"]])

    def add_exam(self, key: str, request_id: str, **kw: Any) -> FakeExam:
        exam = FakeExam(request_id=request_id, patient=key, **kw)
        self.exams.append(exam)
        return exam

    # -- responses -------------------------------------------------------------------------------

    @staticmethod
    def _outcome(status: int, text: str) -> httpx.Response:
        return httpx.Response(
            status,
            json={
                "resourceType": "OperationOutcome",
                "issue": [{"severity": "error", "details": {"text": text}}],
            },
        )

    def _bundle(self, request: httpx.Request, resources: list[dict[str, Any]]) -> httpx.Response:
        offset = int(request.url.params.get("_offset", "0"))
        page = resources[offset : offset + self.page_size]
        links = []
        if offset + self.page_size < len(resources):
            nxt = request.url.copy_merge_params({"_offset": str(offset + self.page_size)})
            links.append({"relation": "next", "url": str(nxt)})
        return httpx.Response(
            200,
            json={
                "resourceType": "Bundle",
                "type": "searchset",
                "total": len(resources),
                "link": links,
                "entry": [{"resource": r} for r in page],
            },
        )

    def _service_request(self, e: FakeExam) -> dict[str, Any]:
        return {
            "resourceType": "ServiceRequest",
            "id": e.request_id,
            "status": "active",  # HippoBridge says active whatever the state
            "intent": "order",
            "subject": {"reference": f"Patient/{e.patient}"},
            "code": {
                "coding": [{"system": f"{BASE}/fhir/CodeSystem/analysis-types", "code": e.kind}],
                "text": e.reports[0].title if e.reports else "EXAMEN",
            },
            "authoredOn": e.ordered,
        }

    def _report(self, e: FakeExam) -> httpx.Response:
        body: dict[str, Any] = {
            "resourceType": "DiagnosticReport",
            "id": e.request_id,
            "status": e.status,
            "subject": {"reference": f"Patient/{e.patient}"},
            "basedOn": [{"reference": f"ServiceRequest/{e.request_id}"}],
        }
        if e.status != "registered":  # omitted while the exam is not performed
            body["effectiveDateTime"] = (e.performed or e.ordered).replace(" ", "T")
        if not e.reports:  # no report yet: the resource, without presentedForm
            return httpx.Response(200, json=body)
        return httpx.Response(
            200,
            json={
                **body,
                "presentedForm": [
                    {
                        "contentType": "text/markdown",
                        "title": r.title,
                        "data": r.text,
                        "type": e.kind,
                        "validator": r.validator if r.validated_at else "",
                        "validation_date": r.validated_at,
                    }
                    for r in e.reports
                ],
            },
        )

    def _request(self, e: FakeExam) -> dict[str, Any]:
        """``ServiceRequest/{id}`` (collection sheet): the patient by CNP only."""
        cnp = next((i["value"] for i in self.patients[e.patient]["identifier"]), None)
        body = self._service_request(e)
        body["subject"] = {"identifier": {"system": CNP_SYSTEM, "value": cnp}} if cnp else {}
        return body

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path)
        if self.fail_with:
            return httpx.Response(self.fail_with)
        params = request.url.params
        parts = path.strip("/").split("/")
        if parts[:2] == ["fhir", "Patient"] and len(parts) == 3:
            found = self.patients.get(parts[2])
            if found is None:
                return self._outcome(500, "Patient name from navbar is empty, invalid patient id")
            return httpx.Response(200, json=found)
        if parts == ["fhir", "Patient"]:
            q = params.get("q", "")
            hits = [p for p in self.patients.values() if any(i["value"] == q for i in p["identifier"])]
            if not hits:  # a name: every word in "FAMILY GIVEN"
                words = q.upper().split()
                hits = [p for p in self.patients.values() if all(w in self._full_name(p) for w in words)]
            if len(hits) == 1:
                return httpx.Response(200, json=hits[0])
            if hits:  # HippoBridge lists stubs: id, one name text, sex, birth date; at most 20
                stubs = [
                    {
                        "resourceType": "Patient",
                        "id": p["id"],
                        "name": [{"use": "official", "text": self._full_name(p)}],
                        "gender": p["gender"],
                        "birthDate": p["birthDate"],
                    }
                    for p in hits[:20]
                ]
                return httpx.Response(
                    200,
                    json={
                        "resourceType": "Bundle",
                        "type": "searchset",
                        "total": len(stubs),
                        "entry": [{"resource": r} for r in stubs],
                    },
                )
            return self._outcome(200, "No patients found for the specified search criteria")
        if parts == ["fhir", "ServiceRequest"]:
            key = params.get("patient", "")
            return self._bundle(request, [self._service_request(e) for e in self.exams if e.patient == key])
        if parts[:2] in (["fhir", "DiagnosticReport"], ["fhir", "ServiceRequest"]) and len(parts) == 3:
            exam = next((e for e in self.exams if e.request_id == parts[2]), None)
            if exam is None:
                return self._outcome(404, "Report not found")
            if parts[1] == "DiagnosticReport":
                return self._report(exam)
            return httpx.Response(200, json=self._request(exam))
        return httpx.Response(404)
