from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from airlock.bridge.api import BridgeApi
from airlock.bridge.dicom.pacs import PacsClient
from airlock.bridge.hippo import HippoClient
from airlock.bridge.state import BridgeState
from airlock.config import BridgeSettings
from airlock.shared.db import utcnow


class PermanentError(RuntimeError):
    """Retrying will not help (bad payload, unknown patient data); the job fails for staff."""


@dataclass
class BridgeContext:
    settings: BridgeSettings
    api: BridgeApi
    pacs: PacsClient
    hippo: HippoClient
    state: BridgeState
    clock: Callable[[], datetime] = field(default=utcnow)
