"""Ticket codes, phone numbers and the proof of work."""

from __future__ import annotations

import hashlib
import itertools

import pytest

from airlock.portal.services.codes import (
    ALPHABET,
    CODE_LENGTH,
    code_hash,
    format_code,
    leading_zero_bits,
    mask_phone,
    new_code,
    normalise_code,
    normalise_phone,
    pow_challenge,
    pow_ok,
)

KEY = bytes(32)
RO = ["+407"]


def test_codes_use_the_unambiguous_alphabet() -> None:
    for _ in range(200):
        code = new_code()
        assert len(code) == CODE_LENGTH and set(code) <= set(ALPHABET)
    assert not set("IO01") & set(ALPHABET)


@pytest.mark.parametrize("raw", ["KQ7M2XPA9RTE", "kq7m-2xpa-9rte", " KQ7M 2XPA 9RTE ", "KQ7M\n2XPA\t9RTE"])
def test_code_input_is_normalised(raw: str) -> None:
    assert normalise_code(raw) == "KQ7M2XPA9RTE"


@pytest.mark.parametrize("raw", ["", "KQ7M2XPA9RT", "KQ7M2XPA9RTEE", "KQ7M2XPA9RT0", "KQ7M2XPA9RTI"])
def test_bad_codes_are_refused(raw: str) -> None:
    assert normalise_code(raw) is None


def test_code_hash_is_keyed() -> None:
    assert code_hash(KEY, "KQ7M2XPA9RTE") != code_hash(bytes([1]) * 32, "KQ7M2XPA9RTE")
    assert format_code("KQ7M2XPA9RTE") == "KQ7M-2XPA-9RTE"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0722 123 456", "+40722123456"),
        ("+40 722-123-456", "+40722123456"),
        ("0040722123456", "+40722123456"),
        ("(0722) 123.456", "+40722123456"),
        ("0212 345 678", None),  # landline
        ("+36 30 123 4567", None),  # outside the allowed prefixes
        ("12345", None),
        ("", None),
    ],
)
def test_phone_numbers(raw: str, expected: str | None) -> None:
    assert normalise_phone(raw, RO) == expected


def test_any_country_when_no_prefix_is_configured() -> None:
    assert normalise_phone("+36 30 123 4567", []) == "+36301234567"


def test_mask_shows_last_four_digits_only() -> None:
    assert mask_phone("+40722124107") == "··· 41 07"


def _solve(challenge: str, bits: int) -> str:
    for i in itertools.count():
        nonce = format(i, "x")
        if leading_zero_bits(hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()) >= bits:
            return nonce
    raise AssertionError


def test_proof_of_work_round_trip() -> None:
    challenge = pow_challenge(KEY, "session-a", 3, 8, 1000)
    nonce = _solve(challenge, 8)
    assert pow_ok(KEY, "session-a", 3, challenge, nonce, now=1010)


def test_proof_of_work_is_bound_to_session_counter_and_time() -> None:
    challenge = pow_challenge(KEY, "session-a", 3, 8, 1000)
    nonce = _solve(challenge, 8)
    assert not pow_ok(KEY, "session-b", 3, challenge, nonce, now=1010)  # other session
    assert not pow_ok(KEY, "session-a", 4, challenge, nonce, now=1010)  # already used
    assert not pow_ok(KEY, "session-a", 3, challenge, nonce, now=1000 + 3600)  # stale
    lowered = challenge.replace(".8.", ".1.", 1)  # cannot lower the difficulty
    assert not pow_ok(KEY, "session-a", 3, lowered, nonce, now=1010)
    assert not pow_ok(KEY, "session-a", 3, "garbage", nonce, now=1010)


def test_leading_zero_bits() -> None:
    assert leading_zero_bits(b"\x00\x00\x80") == 16
    assert leading_zero_bits(b"\x01") == 7
    assert leading_zero_bits(b"\xff") == 0
