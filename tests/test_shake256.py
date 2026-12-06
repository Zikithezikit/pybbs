"""SHAKE-256 against the NIST ACVP vectors and against hashlib."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

import pytest
import vector_files
from hypothesis import given
from hypothesis import strategies as st

import pybbs

if TYPE_CHECKING:
    from native_hooks import Hooks

pytestmark = pytest.mark.hooks

ACVP_FILE = "SHAKE-256-FIPS202/internalProjection.json"
XOF_MAX_OUTPUT_SIZE = 65_535


def acvp_cases() -> list[dict[str, str]]:
    groups = vector_files.load_json("acvp", ACVP_FILE)["testGroups"]
    return [case for group in groups for case in group["tests"]]


def test_the_acvp_file_is_the_expected_one() -> None:
    document = vector_files.load_json("acvp", ACVP_FILE)
    assert document["algorithm"] == "SHAKE-256"
    assert document["revision"] == "FIPS202"
    assert len(acvp_cases()) == 237


@pytest.mark.parametrize("case", acvp_cases(), ids=lambda case: f"tc{case['tcId']}")
def test_acvp_vector(hooks: Hooks, case: dict[str, str]) -> None:
    message_bits = int(case["len"])
    output_bits = int(case["outLen"])
    # Every message in the file is a whole number of octets.
    assert message_bits % 8 == 0
    message = bytes.fromhex(case["msg"])
    assert len(message) * 8 == message_bits

    output = bytearray(hooks.shake256(message, (output_bits + 7) // 8))
    remainder = output_bits % 8
    if remainder:
        # ACVP prints a bit string. The bits of a partial last octet are its
        # low bits in FIPS 202 order, and ACVP writes them left-aligned.
        output[-1] = (output[-1] & ((1 << remainder) - 1)) << (8 - remainder)
    assert output.hex().upper() == case["md"]


@given(data=st.binary(max_size=600), output_size=st.integers(min_value=0, max_value=600))
def test_matches_hashlib(hooks: Hooks, data: bytes, output_size: int) -> None:
    assert hooks.shake256(data, output_size) == hashlib.shake_256(data).digest(output_size)


@given(
    data=st.binary(max_size=600),
    output_size=st.integers(min_value=0, max_value=600),
    piece_size=st.integers(min_value=1, max_value=300),
)
def test_absorbing_and_squeezing_in_pieces_changes_nothing(
    hooks: Hooks, data: bytes, output_size: int, piece_size: int
) -> None:
    expected = hashlib.shake_256(data).digest(output_size)
    assert hooks.shake256_in_pieces(data, output_size, piece_size) == expected


@pytest.mark.parametrize("size", [135, 136, 137, 271, 272, 273])
def test_inputs_and_outputs_around_the_block_size(hooks: Hooks, size: int) -> None:
    data = bytes(range(256)) * 2
    assert hooks.shake256(data[:size], size) == hashlib.shake_256(data[:size]).digest(size)


def test_output_size_limit(hooks: Hooks) -> None:
    longest = hooks.shake256(b"abc", XOF_MAX_OUTPUT_SIZE)
    assert longest == hashlib.shake_256(b"abc").digest(XOF_MAX_OUTPUT_SIZE)
    with pytest.raises(pybbs.InvalidInputError):
        hooks.shake256(b"abc", XOF_MAX_OUTPUT_SIZE + 1)
    with pytest.raises(pybbs.InvalidInputError):
        hooks.shake256_in_pieces(b"abc", 8, 0)
