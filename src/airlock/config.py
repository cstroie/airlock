"""Settings from the environment (prefix ``AIRLOCK_``) or ``/etc/airlock/<role>.env``.

One package, two roles that never run on the same host (ADR 0002):
``portal`` in the DMZ, ``bridge`` on the internal network.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Env(StrEnum):
    DEV = "dev"
    TEST = "test"
    PROD = "prod"


class Vhost(StrEnum):
    """Portal applications. Each runs as its own process and Unix user (SECURITY § 5)."""

    PUBLIC = "public"
    STAFF = "staff"
    BRIDGEAPI = "bridgeapi"


class WebServer(StrEnum):
    """The web server in front of the portal (SPEC D97). nginx is the reference; lighttpd is
    supported. It decides how files are handed over and how the bridge certificate is pinned."""

    NGINX = "nginx"
    LIGHTTPD = "lighttpd"


class PortalSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AIRLOCK_", env_file=None, extra="ignore")

    env: Env = Env.PROD
    # MariaDB in production (ADR 0017); each vhost has its own database account.
    database_url: SecretStr = SecretStr("sqlite:///./var/portal.sqlite")
    # 32 random bytes, base64. Encrypts secrets at rest (TOTP seeds). Staff process only.
    data_key: SecretStr = SecretStr("")
    public_origin: str = "https://imagistica.example.ro"
    staff_origin: str = "https://airlock-staff.internal"
    # nginx (reference) or lighttpd; see deploy/nginx and deploy/lighttpd.
    web_server: WebServer = WebServer.NGINX
    # Static files are served by the web server in production; the app serves them only in dev/test.
    serve_static: bool = False
    staging: bool = False  # staging host only: the SMS outbox page (STAGING § 3)
    cookie_secure: bool = True

    # Per-language overrides of the site.institution texts; empty = the catalog's wording (SPEC D98).
    # Language packs (M18): the optional packs that are on (English always is) and the language
    # for visitors whose browser says nothing usable. Changed on the Languages page.
    languages_active: list[str] = ["ro", "hu"]
    language_default: str = "ro"
    institution_name: dict[str, str] = {}
    institution_short: dict[str, str] = {}
    timezone: str = "Europe/Bucharest"  # ages, birthdays and deadlines are local dates
    window_years: int = 5  # SPEC § 5.5

    # SECURITY § 4
    public_session_idle_minutes: int = 15
    staff_session_idle_minutes: int = 30
    session_absolute_hours: int = 8
    totp_issuer: str = "Airlock"

    # Tickets (SPEC § 4.1). 32 random bytes, base64: keys the hash of ticket codes and the
    # proof-of-work challenges. Staff (issue) and public (redeem) processes.
    ticket_key: SecretStr = SecretStr("")
    # Remote identity documents (method R): the public vhost seals with the public key;
    # only the staff vhost holds the private key (airlock-admin generate-document-keys).
    document_public_key: str = ""
    document_private_key: SecretStr = SecretStr("")
    document_max_bytes: int = 10 * 1024 * 1024
    remote_review_days: int = 5  # target for the verifier queue
    # Third-party release (SPEC § 9): recipient kinds that need a second approval by ``head``.
    third_party_dual_kinds: list[str] = ["court", "police", "prosecutor", "lawyer"]
    ticket_valid_days: int = 30
    # SECURITY § 3.3: leading zero bits of the public proof-of-work; 0 disables it.
    pow_bits: int = 16
    otp_minutes: int = 10
    # SMS only to these prefixes (Romanian mobile numbers by default) and within a daily budget.
    sms_allowed_prefixes: list[str] = ["+407"]
    sms_daily_budget: int = 500

    # Retrieval (SPEC § 6, ARCHITECTURE § 9). Files live on the encrypted data volume and
    # are sent by the web server (nginx: X-Accel-Redirect to /_protected/; lighttpd: X-Sendfile with
    # the file's path); the app serves them only in dev/test.
    files_dir: Path = Path("/var/lib/airlock/files")
    accel_redirect: bool = True
    pack_days: int = 7
    share_max_days: int = 30  # longest a parent may share a result with a doctor (M16)
    pack_max_downloads: int = 3
    preview_days: int = 7
    reauth_minutes: int = 10  # SECURITY § 4: re-authentication before download
    max_studies_per_request: int = 20
    max_open_requests: int = 5  # per requester (SECURITY § 3.2)
    max_requests_per_patient_day: int = 10
    max_queued_packs: int = 50
    disk_refuse_percent: int = 90  # SECURITY § 3.4 watermarks
    viewer_download_url: str = ""  # Weasis portable, offered as a separate download
    # Live status over Server-Sent Events (SPEC D96, M13). A stream lives ``sse_lifetime`` seconds
    # and the browser reconnects, so a session that ended is noticed; ``sse_max_streams`` is per process.
    sse_interval: float = 1.5
    sse_keepalive: float = 15.0
    sse_lifetime: float = 120.0
    sse_max_streams: int = 200
    # Uploads (SPEC § 10, SECURITY § 5): one upload is a batch of files sent with tus.
    # Seals staged upload files (public, staff, bridgeapi, admin); not the data key, which
    # stays with the staff process (airlock-admin generate-data-key).
    upload_key: SecretStr = SecretStr("")
    upload_max_bytes: int = 4 * 1024**3
    upload_max_files: int = 5000
    upload_chunk_max: int = 32 * 1024 * 1024  # one tus PATCH; nginx allows a little more
    upload_open_hours: int = 24  # an unfinished upload is discarded after this
    upload_keep_days: int = 7  # staged files after the decision
    upload_link_days: int = 14
    # Archive limits (zip bombs): entries, expanded size, compression ratio.
    archive_max_entries: int = 20000
    archive_max_expanded: int = 8 * 1024**3
    archive_max_ratio: int = 200
    # ClamAV (clamd). Empty socket: scanning is skipped, allowed only with scan_required off.
    clamd_socket: str = "/run/clamav/clamd.ctl"
    scan_required: bool = True
    # ROeID / eIDAS sign-in (SPEC § 4.1 method E, M8): OpenID Connect, authorization code
    # with PKCE. Off until the hospital is a registered relying party (ROADMAP O6).
    eid_enabled: bool = False
    eid_issuer: str = ""
    eid_authorize_url: str = ""
    eid_token_url: str = ""
    eid_jwks_url: str = ""
    eid_client_id: str = ""
    eid_client_secret: SecretStr = SecretStr("")
    eid_scopes: str = "openid profile"
    eid_cnp_claim: str = "cnp"  # claim carrying the national ID; absent for foreign eIDAS users
    eid_algorithms: list[str] = ["RS256", "PS256", "ES256"]
    # Seals the CNP while the bridge matches it (public, bridgeapi); erased when matched.
    eid_key: SecretStr = SecretStr("")
    eid_min_age: int = 18  # 16 if ROeID accepts minors and the DPO agrees (SPEC Q3, § 4.4)
    digest_recipients: list[str] = []  # daily deadline digest (radiology)
    escalation_recipients: list[str] = []  # overdue requests (head of department)

    # Bridge channel (ARCHITECTURE § 3, SECURITY § 7). JSON object {key id: base64 key};
    # two entries during a rotation. Bridge API process only.
    bridge_hmac_keys: dict[str, SecretStr] = {}
    # SHA-1 fingerprints of accepted bridge client certificates, as nginx reports them
    # ($ssl_client_fingerprint). Empty: any certificate signed by the bridge CA.
    bridge_client_fingerprints: list[str] = []
    # lighttpd cannot report a fingerprint; it reports the verified certificate's common name
    # (Forwarded: remote_user). Accepted names; empty: any certificate signed by the bridge CA.
    bridge_client_cns: list[str] = []

    @property
    def debug(self) -> bool:
        return self.env is Env.DEV


class NotifySettings(BaseSettings):
    """Notification sender (portal host, own process and database account)."""

    model_config = SettingsConfigDict(env_prefix="AIRLOCK_NOTIFY_", extra="ignore")

    env: Env = Env.PROD
    database_url: SecretStr = SecretStr("sqlite:///./var/portal.sqlite")
    poll_interval: float = 2.0
    max_attempts: int = 5
    # SMS gateway (ROADMAP O5): "console" logs (dev and test only); "http" posts JSON
    # {"to", "text", "sender"} with a bearer token, adapted once the contract is known;
    # "staging" keeps messages to synthetic numbers for the staff site and sends nothing.
    sms_backend: str = "console"
    sms_url: str = ""
    sms_token: SecretStr = SecretStr("")
    sms_sender: str = "Airlock"
    # Email: "console" or "smtp" (STARTTLS required).
    email_backend: str = "console"
    smtp_host: str = "localhost"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: SecretStr = SecretStr("")
    email_from: str = "Airlock <no-reply@imagistica.example.ro>"
    public_origin: str = "https://imagistica.example.ro"


class PacsSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AIRLOCK_PACS_", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 104
    called_aet: str = "PACS"
    calling_aet: str = "AIRLOCK"
    # Seconds. C-GET of a large study can take minutes; the DIMSE timeout is per message.
    acse_timeout: float = 30
    dimse_timeout: float = 120
    network_timeout: float = 120
    max_find_results: int = 500
    # Storage SOP class UIDs to accept during C-GET beyond the built-in list (e.g. private classes).
    extra_sop_classes: list[str] = []


class HippoSettings(BaseSettings):
    """HippoBridge, the FHIR R4 front of the Hipocrate HIS (SPEC D21, D90). The hospital
    key is the Hipocrate patient id; HippoBridge logs in to Hipocrate with the account
    given here (HTTP Basic), so that account's rights bound what the bridge can read."""

    model_config = SettingsConfigDict(env_prefix="AIRLOCK_HIPPO_", extra="ignore")

    base_url: str = "https://hippobridge.internal/fhir"
    username: str = ""
    password: SecretStr = SecretStr("")
    token: SecretStr = SecretStr("")  # bearer token instead of a Hipocrate account, if a gateway wants one
    ca_file: Path | None = None
    timeout: float = 30  # every call scrapes Hipocrate
    # HippoBridge writes its own origin into identifier systems, so they are matched by suffix.
    cnp_identifier_system: str = "/NamingSystem/patient-cnp"
    retries: int = 3  # Hipocrate sometimes bounces a session to its main page: retry those
    # The released report is the validated Hipocrate text rendered as PDF (SPEC D92).
    report_header: str = ""  # hospital name on the rendered report
    report_font: Path = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")


class BridgeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AIRLOCK_BRIDGE_", extra="ignore")

    env: Env = Env.PROD
    portal_url: str = "https://bridge.airlock.dmz.example"
    work_dir: Path = Path("/var/lib/airlock-bridge/work")
    # Local bookkeeping only (import journal, sync cursors). SQLite: one process, one user (ADR 0017).
    state_db: Path = Path("/var/lib/airlock-bridge/state.sqlite")
    poll_interval: float = 5.0
    worker_name: str = "bridge-1"
    # Bridge channel: mutual TLS (client certificate and the portal's CA) plus HMAC.
    client_cert: Path | None = None
    client_key: Path | None = None
    portal_ca: Path | None = None
    hmac_key_id: str = "k1"
    hmac_key: SecretStr = SecretStr("")  # base64 of 32 bytes
    # Key of the HMAC that turns a CNP into the portal's patient identity (never leaves the bridge).
    cnp_hash_key: SecretStr = SecretStr("")
    # Prometheus textfile for node_exporter: metrics leave the bridge host by being
    # scraped there; nothing on the DMZ is scraped from inside (ADR 0002).
    metrics_textfile: Path | None = None
    # SPEC § 5.4: complete when the RIS says so and no new instances for this long.
    completeness_quiet_minutes: int = 30
    # A study that started this long ago counts as quiet on first sight (SPEC § 5.4).
    completeness_study_age_hours: int = 2
    timezone: str = "Europe/Bucharest"  # DICOM study times are hospital local time
    # Portable viewer copied into packs on request (SPEC § 7.1); offered separately as well.
    viewer_dir: Path | None = None
    # Imports of external studies (SPEC § 10.4-10.5).
    issuer_of_patient_id: str = "HOSPITAL"  # IssuerOfPatientID written on reconciled studies
    import_max_files: int = 20000
    import_max_expanded: int = 8 * 1024**3
    require_ris_completed: bool = True
    pacs: PacsSettings = Field(default_factory=PacsSettings)
    hippo: HippoSettings = Field(default_factory=lambda: HippoSettings())


@lru_cache
def portal_settings() -> PortalSettings:
    return PortalSettings()


@lru_cache
def bridge_settings() -> BridgeSettings:
    return BridgeSettings()
