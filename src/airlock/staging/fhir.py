"""A HippoBridge stand-in over the synthetic roster, over HTTP.

Serves what the bridge asks (bridge/hippo.py), in HippoBridge's own shapes (SPEC D90):
``/fhir/Patient/{id}`` (unknown: HTTP 500 OperationOutcome), ``/fhir/Patient?q={cnp}``,
``/fhir/ServiceRequest?patient={id}`` (paged, with ``next`` links), ``/fhir/ServiceRequest/{id}``,
and ``/fhir/DiagnosticReport/{id}``. HTTP Basic auth: any user name, the configured
password.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import logging
import threading
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from airlock.staging.synthetic import Patient, Study

log = logging.getLogger("airlock.staging.fhir")

CNP_PATH = "/NamingSystem/patient-cnp"
KIND = {"CT": "ct", "MR": "irm", "US": "eco"}


def report_text(patient: Patient, study: Study) -> str:
    return (
        "RAPORT SINTETIC - NU ESTE UN DOCUMENT MEDICAL\n"
        f"{study.description}, {study.when:%d.%m.%Y}, cerere {study.request_id}.\n"
        "Fără modificări patologice decelabile. Înregistrare existentă doar pe sistemul de staging."
    )


@dataclass
class FhirStore:
    patients: list[Patient]
    page_size: int = 20

    def __post_init__(self) -> None:
        self.by_key = {p.key: p for p in self.patients}
        self.by_request = {s.request_id: (p, s) for p in self.patients for s in p.studies}

    def patient(self, base: str, p: Patient) -> dict[str, Any]:
        return {
            "resourceType": "Patient",
            "id": p.key,
            "active": True,
            "identifier": [{"use": "official", "system": f"{base}{CNP_PATH}", "value": p.cnp}],
            "name": [{"use": "official", "family": p.family.upper(), "given": [p.given.upper()]}],
            "gender": {"M": "male", "F": "female"}[p.sex],
            "birthDate": p.birth.isoformat(),
        }

    @staticmethod
    def service_request(base: str, p: Patient, s: Study) -> dict[str, Any]:
        return {
            "resourceType": "ServiceRequest",
            "id": s.request_id,
            "status": "active",  # HippoBridge says active whatever the state
            "intent": "order",
            "subject": {"reference": f"Patient/{p.key}"},
            "code": {
                "coding": [{"system": f"{base}/CodeSystem/analysis-types", "code": KIND[s.modality]}],
                "text": s.description.upper(),
            },
            "authoredOn": datetime.combine(s.when, time(8, 0)).isoformat(),
        }

    @staticmethod
    def _validated(s: Study) -> str:
        return datetime.combine(s.when + timedelta(days=1), time(12, 0)).isoformat()

    def diagnostic_report(self, p: Patient, s: Study) -> tuple[int, dict[str, Any]]:
        # HippoBridge's status: final with result text, preliminary when performed without
        # text, registered when not performed (no effectiveDateTime); no presentedForm without text
        status = {"final": "final", "preliminary": "preliminary"}.get(s.report, "registered")
        body: dict[str, Any] = {
            "resourceType": "DiagnosticReport",
            "id": s.request_id,
            "status": status,
            "subject": {"reference": f"Patient/{p.key}"},
            "basedOn": [{"reference": f"ServiceRequest/{s.request_id}"}],
        }
        if status != "registered":
            body["effectiveDateTime"] = f"{s.when:%Y-%m-%d}T10:30:00"
        if status != "final":
            return 200, body
        return 200, body | {
            "presentedForm": [
                {
                    "contentType": "text/markdown",
                    "title": s.description.upper(),
                    "data": report_text(p, s),
                    "type": KIND[s.modality],
                    "validator": "DR. SINTETIC",
                    "validation_date": self._validated(s),
                }
            ],
        }

    def request(self, base: str, p: Patient, s: Study) -> dict[str, Any]:
        body = self.service_request(base, p, s)
        body["subject"] = {"identifier": {"system": f"{base}{CNP_PATH}", "value": p.cnp}}
        return body

    def handle(self, base: str, path: str, params: dict[str, str]) -> tuple[int, dict[str, Any]]:
        parts = path.strip("/").split("/")
        fhir = f"{base}/fhir"
        if parts[:2] == ["fhir", "Patient"] and len(parts) == 3:
            p = self.by_key.get(parts[2])
            if p is None:
                return 500, _outcome("Patient name from navbar is empty, invalid patient id")
            return 200, self.patient(fhir, p)
        if parts == ["fhir", "Patient"]:
            hits = [p for p in self.patients if p.cnp == params.get("q")]
            if hits:
                return 200, self.patient(fhir, hits[0])
            return 200, _outcome("No patients found for the specified search criteria")
        if parts == ["fhir", "ServiceRequest"]:
            p = self.by_key.get(params.get("patient", ""))
            found = [self.service_request(fhir, p, s) for s in p.studies] if p else []
            return 200, self.bundle(fhir, "ServiceRequest", params, found)
        if parts[:2] in (["fhir", "DiagnosticReport"], ["fhir", "ServiceRequest"]) and len(parts) == 3:
            if parts[2] not in self.by_request:
                return 404, _outcome("not found")
            p, s = self.by_request[parts[2]]
            if parts[1] == "DiagnosticReport":
                return self.diagnostic_report(p, s)
            return 200, self.request(fhir, p, s)
        return 404, _outcome("not found")

    def bundle(
        self, base: str, resource: str, params: dict[str, str], found: list[dict[str, Any]]
    ) -> dict[str, Any]:
        try:
            offset = max(0, int(params.get("_offset", "0")))
        except ValueError:
            offset = 0
        count = self.page_size
        links = [{"relation": "self", "url": f"{base}/{resource}?{urlencode(params)}"}]
        if offset + count < len(found):
            nxt = params | {"_offset": str(offset + count)}
            links.append({"relation": "next", "url": f"{base}/{resource}?{urlencode(nxt)}"})
        return {
            "resourceType": "Bundle",
            "type": "searchset",
            "total": len(found),
            "link": links,
            "entry": [{"resource": r} for r in found[offset : offset + count]],
        }


def _outcome(text: str) -> dict[str, Any]:
    return {"resourceType": "OperationOutcome", "issue": [{"severity": "error", "details": {"text": text}}]}


def _password(header: str) -> str:
    scheme, _, value = header.partition(" ")
    if scheme != "Basic":
        return ""
    try:
        return base64.b64decode(value, validate=True).decode().partition(":")[2]
    except (binascii.Error, UnicodeDecodeError):
        return ""


def make_server(
    store: FhirStore, *, host: str = "127.0.0.1", port: int = 8090, password: str = ""
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "fake-hippobridge"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            given = _password(self.headers.get("authorization", ""))
            if password and not hmac.compare_digest(given.encode(), password.encode()):
                self.send_response(401)
                self.send_header("www-authenticate", 'Basic realm="HippoBridge"')
                self.send_header("content-length", "0")
                self.end_headers()
                return
            url = urlsplit(self.path)
            params = {k: v[0] for k, v in parse_qs(url.query).items()}
            base = f"http://{self.headers.get('host', f'{host}:{port}')}"
            self._send(*store.handle(base, url.path, params))

    return ThreadingHTTPServer((host, port), Handler)


def serve_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread
