"""HippoBridge client: the hospital's FHIR R4 gateway to the HIS/RIS (SPEC D21).

Read-only and narrow: one patient by hospital identifier, the radiology reports' status
and the RIS order status per accession. The gateway profile is still open (SPEC Q2), so
identifier systems are configuration and anything unexpected fails loudly.
"""

from __future__ import annotations

import base64
import ssl
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date
from typing import Any

import httpx

from airlock.config import HippoSettings

MAX_PAGES = 20

REPORT_STATUS = {
    "final": "final",
    "amended": "final",
    "corrected": "final",
    "appended": "final",
    "preliminary": "preliminary",
    "partial": "preliminary",
}
ORDER_DONE = {"completed"}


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


def http_client(settings: HippoSettings) -> httpx.Client:
    token = settings.token.get_secret_value()
    headers = {"accept": "application/fhir+json", "user-agent": "airlock-bridge"}
    if token:
        headers["authorization"] = f"Bearer {token}"
    verify = ssl.create_default_context(cafile=str(settings.ca_file) if settings.ca_file else None)
    return httpx.Client(
        trust_env=False,  # internal service: no environment proxies
        base_url=settings.base_url.rstrip("/") + "/",
        headers=headers,
        verify=verify,
        timeout=settings.timeout,
        follow_redirects=False,
    )


def _name(resource: dict[str, Any]) -> str:
    names = resource.get("name") or []
    official = next((n for n in names if n.get("use") == "official"), names[0] if names else {})
    if official.get("text"):
        return str(official["text"]).strip()
    parts = [*official.get("given", []), official.get("family", "")]
    return " ".join(p for p in parts if p).strip()


def _name_parts(resource: dict[str, Any]) -> tuple[str, str]:
    names = resource.get("name") or []
    official = next((n for n in names if n.get("use") == "official"), names[0] if names else {})
    return str(official.get("family", "") or ""), " ".join(official.get("given", []) or [])


class HippoClient:
    def __init__(self, client: httpx.Client, settings: HippoSettings) -> None:
        self.http, self.s = client, settings

    def _search(self, resource: str, params: dict[str, str]) -> Iterator[dict[str, Any]]:
        url: str | None = resource
        query: dict[str, str] | None = params | {"_count": "100"}
        for _ in range(MAX_PAGES):
            if url is None:
                return
            r = self.http.get(url, params=query)
            if r.status_code != 200:
                raise HippoError(f"HippoBridge {resource}: HTTP {r.status_code}")
            bundle = r.json()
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
                # an absolute link must stay on the gateway: the token goes with every request
                if not url.startswith(str(self.http.base_url)):
                    raise HippoError(f"HippoBridge {resource}: next link leaves the gateway")
            elif url is not None and url.startswith("/"):
                raise HippoError(f"HippoBridge {resource}: next link outside the base path")
            query = None  # the next link carries its own query
        raise HippoError(f"HippoBridge {resource}: more than {MAX_PAGES} pages")

    def _identifier(self, resource: dict[str, Any], system: str) -> str | None:
        for ident in resource.get("identifier", []):
            if ident.get("system") == system and ident.get("value"):
                return str(ident["value"])
        return None

    def patient_by_cnp(self, cnp: str) -> PatientInfo | None:
        """The hospital patient with this national ID, if exactly one (provider uploads)."""
        if not self.s.cnp_identifier_system:
            return None
        found = list(self._search("Patient", {"identifier": f"{self.s.cnp_identifier_system}|{cnp}"}))
        if len(found) != 1 or self._identifier(found[0], self.s.cnp_identifier_system) != cnp:
            return None
        key = self._identifier(found[0], self.s.patient_identifier_system)
        return self.patient(key) if key else None

    def patient(self, hospital_key: str) -> PatientInfo | None:
        found = list(
            self._search("Patient", {"identifier": f"{self.s.patient_identifier_system}|{hospital_key}"})
        )
        if not found:
            return None
        if len(found) > 1:
            raise HippoError("HippoBridge returned several patients for one hospital identifier")
        res = found[0]
        if self._identifier(res, self.s.patient_identifier_system) != hospital_key:
            raise HippoError("HippoBridge patient identifier does not match the query")
        if not res.get("birthDate"):
            raise HippoError("HippoBridge patient without birth date")
        gender = {"male": "M", "female": "F"}.get(str(res.get("gender", "")))
        family, given = _name_parts(res)
        return PatientInfo(
            fhir_id=str(res["id"]),
            hospital_key=hospital_key,
            display_name=_name(res),
            birth_date=date.fromisoformat(str(res["birthDate"])[:10]),
            sex=gender,
            family=family,
            given=given,
            cnp=self._identifier(res, self.s.cnp_identifier_system) if self.s.cnp_identifier_system else None,
        )

    def report_status(self, patient: PatientInfo) -> dict[str, str]:
        """accession → none | preliminary | final, from radiology DiagnosticReports."""
        out: dict[str, str] = {}
        rank = {"none": 0, "preliminary": 1, "final": 2}
        for res in self._search("DiagnosticReport", {"subject": f"Patient/{patient.fhir_id}"}):
            accession = self._identifier(res, self.s.accession_identifier_system)
            if not accession:
                continue
            status = REPORT_STATUS.get(str(res.get("status")), "none")
            if rank[status] > rank[out.get(accession, "none")]:
                out[accession] = status
        return out

    def report_pdf(self, patient: PatientInfo, accession: str) -> bytes | None:
        """The final report's PDF (``presentedForm``, inline base64 or a relative URL)."""
        for res in self._search("DiagnosticReport", {"subject": f"Patient/{patient.fhir_id}"}):
            if self._identifier(res, self.s.accession_identifier_system) != accession:
                continue
            if REPORT_STATUS.get(str(res.get("status"))) != "final":
                continue
            for form in res.get("presentedForm", []):
                if form.get("contentType") != "application/pdf":
                    continue
                if form.get("data"):
                    data = base64.b64decode(str(form["data"]), validate=True)
                elif form.get("url") and not str(form["url"]).startswith(("http:", "https:", "//")):
                    r = self.http.get(str(form["url"]))  # same gateway only
                    if r.status_code != 200:
                        raise HippoError(f"HippoBridge report content: HTTP {r.status_code}")
                    data = r.content
                else:
                    continue
                if not data.startswith(b"%PDF-"):
                    raise HippoError("HippoBridge report content is not a PDF")
                return data
        return None

    def orders_completed(self, patient: PatientInfo) -> set[str]:
        """Accessions whose RIS order is completed (SPEC § 5.4)."""
        done: set[str] = set()
        for res in self._search("ServiceRequest", {"subject": f"Patient/{patient.fhir_id}"}):
            accession = self._identifier(res, self.s.accession_identifier_system)
            if accession and res.get("status") in ORDER_DONE:
                done.add(accession)
        return done
