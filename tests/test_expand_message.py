"""expand_message_xmd and expand_message_xof against RFC 9380.

The vectors are the ones of RFC 9380 appendix K. The property tests compare
with a direct transcription of sections 5.3.1 and 5.3.2 on top of hashlib.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

import pytest
import vector_files
from hypothesis import given
from hypothesis import strategies as st

import pybbs

if TYPE_CHECKING:
    from collections.abc import Callable

    from native_hooks import Hooks

    Reference = Callable[[bytes, bytes, int], bytes]

pytestmark = pytest.mark.hooks

XMD = 0  # the SHA-256 ciphersuite
XOF = 1  # the SHAKE-256 ciphersuite
MAX_DST_SIZE = 255
XMD_MAX_OUTPUT_SIZE = 255 * 32
XOF_MAX_OUTPUT_SIZE = 65_535


def rfc_cases(name: str) -> list[dict[str, str]]:
    cases: list[dict[str, str]] = vector_files.load_json("rfc9380", name)["tests"]
    return cases


def rfc_dst(name: str) -> bytes:
    dst: str = vector_files.load_json("rfc9380", name)["DST"]
    return dst.encode("ascii")


def reference_xmd(message: bytes, dst: bytes, size: int) -> bytes:
    """RFC 9380 section 5.3.1 with SHA-256."""
    blocks = -(-size // 32)
    dst_prime = dst + bytes([len(dst)])
    first = hashlib.sha256(
        bytes(64) + message + size.to_bytes(2, "big") + b"\x00" + dst_prime
    ).digest()
    block = hashlib.sha256(first + b"\x01" + dst_prime).digest()
    output = block
    for index in range(2, blocks + 1):
        mixed = bytes(a ^ b for a, b in zip(first, block, strict=True))
        block = hashlib.sha256(mixed + bytes([index]) + dst_prime).digest()
        output += block
    return output[:size]


def reference_xof(message: bytes, dst: bytes, size: int) -> bytes:
    """RFC 9380 section 5.3.2 with SHAKE-256."""
    dst_prime = dst + bytes([len(dst)])
    return hashlib.shake_256(message + size.to_bytes(2, "big") + dst_prime).digest(size)


@pytest.mark.parametrize(
    ("suite", "name"),
    [(XMD, "expand_message_xmd_SHA256_38.json"), (XOF, "expand_message_xof_SHAKE256_36.json")],
)
def test_rfc9380_vectors(hooks: Hooks, suite: int, name: str) -> None:
    cases = rfc_cases(name)
    assert len(cases) == 10
    for case in cases:
        size = int(case["len_in_bytes"], 16)
        message = case["msg"].encode("ascii")
        output = hooks.expand_message(suite, message, rfc_dst(name), size)
        assert output.hex() == case["uniform_bytes"]


def test_the_references_reproduce_the_rfc_vectors() -> None:
    for name, reference in (
        ("expand_message_xmd_SHA256_38.json", reference_xmd),
        ("expand_message_xof_SHAKE256_36.json", reference_xof),
    ):
        for case in rfc_cases(name):
            size = int(case["len_in_bytes"], 16)
            output = reference(case["msg"].encode("ascii"), rfc_dst(name), size)
            assert output.hex() == case["uniform_bytes"]


def test_rfc9380_long_dst_vectors_are_refused(hooks: Hooks) -> None:
    # RFC 9380 section 5.3.3 lets an implementation hash a tag of more than
    # 255 octets. The BBS draft does not: hash_to_scalar aborts on one. These
    # vectors use a 256-octet tag, so every one of them has to be refused.
    name = "expand_message_xmd_SHA256_256.json"
    dst = rfc_dst(name)
    assert len(dst) == MAX_DST_SIZE + 1
    for case in rfc_cases(name):
        with pytest.raises(pybbs.InvalidInputError):
            hooks.expand_message(XMD, case["msg"].encode("ascii"), dst, 32)


@given(
    message=st.binary(max_size=300),
    dst=st.binary(min_size=1, max_size=MAX_DST_SIZE),
    size=st.integers(min_value=1, max_value=400),
)
def test_xmd_matches_the_reference(hooks: Hooks, message: bytes, dst: bytes, size: int) -> None:
    assert hooks.expand_message(XMD, message, dst, size) == reference_xmd(message, dst, size)


@given(
    message=st.binary(max_size=300),
    dst=st.binary(min_size=1, max_size=MAX_DST_SIZE),
    size=st.integers(min_value=1, max_value=400),
)
def test_xof_matches_the_reference(hooks: Hooks, message: bytes, dst: bytes, size: int) -> None:
    assert hooks.expand_message(XOF, message, dst, size) == reference_xof(message, dst, size)


@pytest.mark.parametrize(
    ("suite", "largest", "reference"),
    [(XMD, XMD_MAX_OUTPUT_SIZE, reference_xmd), (XOF, XOF_MAX_OUTPUT_SIZE, reference_xof)],
)
def test_output_size_limits(hooks: Hooks, suite: int, largest: int, reference: Reference) -> None:
    assert hooks.expand_message(suite, b"msg", b"dst", largest) == reference(
        b"msg", b"dst", largest
    )
    with pytest.raises(pybbs.InvalidInputError):
        hooks.expand_message(suite, b"msg", b"dst", largest + 1)
    with pytest.raises(pybbs.InvalidInputError):
        hooks.expand_message(suite, b"msg", b"dst", 0)


@pytest.mark.parametrize("suite", [XMD, XOF])
def test_dst_size_limit(hooks: Hooks, suite: int) -> None:
    assert len(hooks.expand_message(suite, b"msg", bytes(MAX_DST_SIZE), 48)) == 48
    with pytest.raises(pybbs.InvalidInputError):
        hooks.expand_message(suite, b"msg", bytes(MAX_DST_SIZE + 1), 48)
    # RFC 9380 section 3.1: a tag has nonzero length.
    with pytest.raises(pybbs.InvalidInputError):
        hooks.expand_message(suite, b"msg", b"", 48)


def test_unknown_ciphersuite_number_is_refused(hooks: Hooks) -> None:
    for number in (-1, 2, 255):
        with pytest.raises(ValueError, match="unknown ciphersuite"):
            hooks.expand_message(number, b"msg", b"dst", 48)
