"""A HippoBridge stand-in: FHIR R4 searches over the synthetic roster, over HTTP.

Serves exactly what the bridge asks (bridge/hippo.py): ``Patient?identifier=``,
``DiagnosticReport?subject=`` with the report PDF inline, ``ServiceRequest?subject=``,
paged with ``next`` links. A bearer token is required when one is configured.
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from airlock.staging.synthetic import Patient, report_pdf

log = logging.getLogger("airlock.staging.fhir")

PATIENT_SYSTEM = "urn:hospital:patient-id"
ACCESSION_SYSTEM = "urn:hospital:accession"
CNP_SYSTEM = "urn:ro:cnp"


@dataclass
class FhirStore:
    patients: list[Patient]
    page_size: int = 20

    def __post_init__(self) -> None:
        self.by_ref = {f"Patient/{self._id(p)}": p for p in self.patients}

    @staticmethod
    def _id(p: Patient) -> str:
        return p.key.lower()

    def patient(self, p: Patient) -> dict[str, Any]:
        return {
            "resourceType": "Patient",
            "id": self._id(p),
            "identifier": [
                {"system": PATIENT_SYSTEM, "value": p.key},
                {"system": CNP_SYSTEM, "value": p.cnp},
            ],
            "name": [{"use": "official", "family": p.family, "given": p.given.split()}],
            "gender": {"M": "male", "F": "female"}[p.sex],
            "birthDate": p.birth.isoformat(),
        }

    def reports(self, p: Patient) -> list[dict[str, Any]]:
        out = []
        for s in p.studies:
            if s.report == "none":
                continue
            res: dict[str, Any] = {
                "resourceType": "DiagnosticReport",
                "id": f"dr-{s.accession.lower()}",
                "status": s.report,
                "subject": {"reference": f"Patient/{self._id(p)}"},
                "identifier": [{"system": ACCESSION_SYSTEM, "value": s.accession}],
                "effectiveDateTime": s.when.isoformat(),
            }
            if s.report == "final":
                pdf = base64.b64encode(report_pdf(p, s)).decode()
                res["presentedForm"] = [{"contentType": "application/pdf", "data": pdf}]
            out.append(res)
        return out

    def orders(self, p: Patient) -> list[dict[str, Any]]:
        return [
            {
                "resourceType": "ServiceRequest",
                "id": f"sr-{s.accession.lower()}",
                "status": "completed" if s.order_done else "active",
                "subject": {"reference": f"Patient/{self._id(p)}"},
                "identifier": [{"system": ACCESSION_SYSTEM, "value": s.accession}],
            }
            for s in p.studies
        ]

    def search(self, resource: str, params: dict[str, str]) -> list[dict[str, Any]] | None:
        """Matching resources, or None for an unknown resource type."""
        if resource == "Patient":
            system, _, value = params.get("identifier", "").partition("|")
            return [
                self.patient(p)
                for p in self.patients
                if (system, value) in ((PATIENT_SYSTEM, p.key), (CNP_SYSTEM, p.cnp))
            ]
        build = {"DiagnosticReport": self.reports, "ServiceRequest": self.orders}.get(resource)
        if build is None:
            return None
        p = self.by_ref.get(params.get("subject", ""))
        return build(p) if p else []

    def bundle(self, base: str, resource: str, params: dict[str, str]) -> dict[str, Any] | None:
        found = self.search(resource, params)
        if found is None:
            return None
        try:
            offset = max(0, int(params.get("_offset", "0")))
            count = min(self.page_size, max(1, int(params.get("_count", str(self.page_size)))))
        except ValueError:
            offset, count = 0, self.page_size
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


def make_server(
    store: FhirStore, *, host: str = "127.0.0.1", port: int = 8090, token: str = "", prefix: str = "/fhir"
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "fake-hippobridge"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/fhir+json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if token and not hmac.compare_digest(
                self.headers.get("authorization", "").encode(), f"Bearer {token}".encode()
            ):
                self._send(401, {"resourceType": "OperationOutcome", "issue": [{"code": "login"}]})
                return
            url = urlsplit(self.path)
            if not url.path.startswith(prefix + "/"):
                self._send(404, {"resourceType": "OperationOutcome", "issue": [{"code": "not-found"}]})
                return
            resource = url.path[len(prefix) + 1 :]
            params = {k: v[0] for k, v in parse_qs(url.query).items()}
            host_header = self.headers.get("host", f"{host}:{port}")
            body = store.bundle(f"http://{host_header}{prefix}", resource, params)
            if body is None:
                self._send(404, {"resourceType": "OperationOutcome", "issue": [{"code": "not-supported"}]})
            else:
                self._send(200, body)

    return ThreadingHTTPServer((host, port), Handler)


def serve_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread
