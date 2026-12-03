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


LOCALES = ("ro", "en", "hu")
DEFAULT_LOCALE = "ro"


class PortalSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AIRLOCK_", env_file=None, extra="ignore")

    env: Env = Env.PROD
    # MariaDB in production (ADR 0017); each vhost has its own database account.
    database_url: SecretStr = SecretStr("sqlite:///./var/portal.sqlite")
    # 32 random bytes, base64. Encrypts secrets at rest (TOTP seeds). Staff process only.
    data_key: SecretStr = SecretStr("")
    public_origin: str = "https://imagistica.example.ro"
    staff_origin: str = "https://airlock-staff.internal"
    # Static files are served by nginx in production; the app serves them only in dev/test.
    serve_static: bool = False
    cookie_secure: bool = True

    timezone: str = "Europe/Bucharest"  # ages, birthdays and deadlines are local dates
    window_years: int = 5  # SPEC § 5.5

    # SECURITY § 4
    public_session_idle_minutes: int = 15
    staff_session_idle_minutes: int = 30
    session_absolute_hours: int = 8
    totp_issuer: str = "Airlock"

    @property
    def debug(self) -> bool:
        return self.env is Env.DEV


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


class BridgeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AIRLOCK_BRIDGE_", extra="ignore")

    env: Env = Env.PROD
    portal_url: str = "https://bridge.airlock.dmz.example"
    work_dir: Path = Path("/var/lib/airlock-bridge/work")
    # Local bookkeeping only (import journal, sync cursors). SQLite: one process, one user (ADR 0017).
    state_db: Path = Path("/var/lib/airlock-bridge/state.sqlite")
    poll_interval: float = 5.0
    pacs: PacsSettings = Field(default_factory=PacsSettings)


@lru_cache
def portal_settings() -> PortalSettings:
    return PortalSettings()


@lru_cache
def bridge_settings() -> BridgeSettings:
    return BridgeSettings()
