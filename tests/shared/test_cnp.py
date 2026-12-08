"""The CNP helpers and the PACS-only surrogate key (bridge search, SPEC D94)."""

from __future__ import annotations

import base64
from datetime import date

from pydantic import SecretStr

from airlock.bridge.handlers.search import name_pattern
from airlock.bridge.identity import SURROGATE_RE, surrogate_key
from airlock.config import BridgeSettings
from airlock.shared import cnp
from airlock.staging.synthetic import make_cnp


def test_valid_birth_date_and_sex() -> None:
    man, girl = make_cnp(date(1958, 3, 14), "M", 40, 123), make_cnp(date(2016, 4, 11), "F", 12, 7)
    assert cnp.valid(man) and cnp.valid(girl)
    assert (cnp.birth_date(man), cnp.sex(man)) == (date(1958, 3, 14), "M")
    assert (cnp.birth_date(girl), cnp.sex(girl)) == (date(2016, 4, 11), "F")
    wrong = man[:12] + str((int(man[12]) + 1) % 10)
    assert not cnp.valid(wrong) and not cnp.valid("P0048213") and not cnp.valid("0" + man[1:])
    resident = "7" + man[1:12]  # 7/8: no century in the code
    assert cnp.birth_date(resident + "0") is None


def test_name_pattern() -> None:
    assert name_pattern("Marinescu Matei") == "MARINESCU*MATEI*"
    assert name_pattern("  Ștefănescu-Pop  ana ") == "STEFANESCU-POP*ANA*"
    assert name_pattern("Li") is None  # too short to send to the PACS
    assert name_pattern("P0048213") is None and name_pattern("5160411400129") is None


def test_surrogate_key_is_stable_and_needs_the_key() -> None:
    person = make_cnp(date(1958, 3, 14), "M", 40, 123)
    with_key = BridgeSettings(cnp_hash_key=SecretStr(base64.b64encode(b"c" * 32).decode()))
    key = surrogate_key(with_key, person)
    assert key is not None and SURROGATE_RE.fullmatch(key) and person not in key
    assert surrogate_key(with_key, person) == key
    assert surrogate_key(with_key, make_cnp(date(1958, 3, 14), "M", 40, 124)) != key
    assert surrogate_key(BridgeSettings(), person) is None
