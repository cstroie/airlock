"""A minimal HippoBridge (FHIR R4) for tests, served through httpx.MockTransport."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from airlock.config import HippoSettings

PATIENT_SYSTEM = "urn:test:patient"
ACCESSION_SYSTEM = "urn:test:accession"


@dataclass
class FakeHippo:
    patients: dict[str, dict[str, Any]] = field(default_factory=dict)  # hospital key -> Patient
    reports: list[dict[str, Any]] = field(default_factory=list)
    orders: list[dict[str, Any]] = field(default_factory=list)
    fail_with: int | None = None
    page_size: int = 2  # small, so paging is exercised
    calls: list[str] = field(default_factory=list)

    def settings(self) -> HippoSettings:
        return HippoSettings(
            base_url="https://hippo.test/fhir",
            patient_identifier_system=PATIENT_SYSTEM,
            accession_identifier_system=ACCESSION_SYSTEM,
        )

    def client(self) -> httpx.Client:
        return httpx.Client(base_url="https://hippo.test/fhir/", transport=httpx.MockTransport(self._handle))

    def add_patient(self, key: str, family: str, given: str, birth: str, gender: str = "male") -> str:
        fhir_id = f"pat-{len(self.patients) + 1}"
        self.patients[key] = {
            "resourceType": "Patient",
            "id": fhir_id,
            "birthDate": birth,
            "gender": gender,
            "identifier": [{"system": PATIENT_SYSTEM, "value": key}],
            "name": [{"use": "official", "family": family, "given": [given]}],
        }
        return fhir_id

    def add_report(self, fhir_id: str, accession: str, status: str) -> None:
        self.reports.append(
            {
                "resourceType": "DiagnosticReport",
                "id": f"dr-{len(self.reports)}",
                "status": status,
                "subject": {"reference": f"Patient/{fhir_id}"},
                "identifier": [{"system": ACCESSION_SYSTEM, "value": accession}],
            }
        )

    def add_order(self, fhir_id: str, accession: str, status: str = "completed") -> None:
        self.orders.append(
            {
                "resourceType": "ServiceRequest",
                "id": f"sr-{len(self.orders)}",
                "status": status,
                "subject": {"reference": f"Patient/{fhir_id}"},
                "identifier": [{"system": ACCESSION_SYSTEM, "value": accession}],
            }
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
                "link": links,
                "entry": [{"resource": r} for r in page],
            },
        )

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.url.path)
        if self.fail_with:
            return httpx.Response(self.fail_with)
        resource = request.url.path.rsplit("/", 1)[-1]
        params = request.url.params
        if resource == "Patient":
            system, _, key = params.get("identifier", "").partition("|")
            found = [
                p
                for p in self.patients.values()
                if any(i.get("system") == system and i.get("value") == key for i in p["identifier"])
            ]
            return self._bundle(request, found)
        subject = params.get("subject", "")
        pool = {"DiagnosticReport": self.reports, "ServiceRequest": self.orders}.get(resource)
        if pool is None:
            return httpx.Response(404)
        return self._bundle(request, [r for r in pool if r["subject"]["reference"] == subject])
