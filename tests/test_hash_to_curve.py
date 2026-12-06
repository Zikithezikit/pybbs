"""hash_to_curve for G1 against RFC 9380, and the draft's hashing fixtures.

RFC 9380 has vectors for the SHA-256 suite only. The SHAKE-256 suite is
defined by the BBS draft and is covered by its generator fixtures, which are
outputs of hash_to_curve.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import vector_files
from hypothesis import given, settings
from hypothesis import strategies as st

import pybbs

if TYPE_CHECKING:
    from native_hooks import Hooks

pytestmark = pytest.mark.hooks

RFC_FILE = "BLS12381G1_XMD:SHA-256_SSWU_RO_.json"
FIELD_PRIME = int(
    "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
    "1eabfffeb153ffffb9feffffffffaaab",
    16,
)
POINT_SIZE = 48
SCALAR_SIZE = 32
MAX_GENERATORS = 65_536
XMD_MOCKED_SCALARS = 170
XOF_MOCKED_SCALARS = 1365


def compress(x: int, y: int) -> bytes:
    """Encode an affine point of E1 as the draft's point_to_octets_E1 does."""
    encoded = bytearray(x.to_bytes(POINT_SIZE, "big"))
    encoded[0] |= 0x80  # compressed form
    if y > (FIELD_PRIME - 1) // 2:
        encoded[0] |= 0x20  # y is the larger of the two roots
    return bytes(encoded)


def test_rfc9380_hash_to_curve_vectors(hooks: Hooks) -> None:
    document = vector_files.load_json("rfc9380", RFC_FILE)
    assert document["ciphersuite"] == "BLS12381G1_XMD:SHA-256_SSWU_RO_"
    assert int(document["field"]["p"], 16) == FIELD_PRIME
    dst = document["dst"].encode("ascii")
    assert len(document["vectors"]) == 5
    for vector in document["vectors"]:
        expected = compress(int(vector["P"]["x"], 16), int(vector["P"]["y"], 16))
        assert hooks.hash_to_curve_g1(0, vector["msg"].encode("ascii"), dst) == expected


def test_generator_fixture(hooks: Hooks, suite_directory: str, suite_number: int) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, "generators.json")
    expected = [fixture["Q1"], *fixture["MsgGenerators"]]
    assert len(expected) == 11
    generators = hooks.create_generators(suite_number, len(expected), len(expected))
    assert [generator.hex() for generator in generators] == expected


def test_p1_fixture(hooks: Hooks, suite_directory: str, suite_number: int) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, "generators.json")
    assert hooks.fixed_point_p1(suite_number).hex() == fixture["P1"]
    assert hooks.compute_p1(suite_number).hex() == fixture["P1"]


def test_generators_are_distinct_and_differ_from_p1(hooks: Hooks, suite_number: int) -> None:
    generators = hooks.create_generators(suite_number, 200, 0)
    assert len(set(generators)) == 200
    assert hooks.fixed_point_p1(suite_number) not in generators
    assert all(len(generator) == POINT_SIZE for generator in generators)


@settings(max_examples=25, deadline=None)
@given(count=st.integers(min_value=0, max_value=40), data=st.data())
def test_extending_a_generator_list_gives_the_same_list(
    hooks: Hooks, count: int, data: st.DataObject
) -> None:
    split = data.draw(st.integers(min_value=0, max_value=count))
    for suite_number in (0, 1):
        whole = hooks.create_generators(suite_number, count, count)
        assert hooks.create_generators(suite_number, count, split) == whole
        assert hooks.create_generators(suite_number, 40, 0)[:count] == whole


def test_generator_count_limit(hooks: Hooks) -> None:
    with pytest.raises(pybbs.InvalidInputError):
        hooks.create_generators(0, MAX_GENERATORS + 1, 0)
    with pytest.raises(pybbs.InvalidInputError):
        hooks.create_generators(0, 4, 5)


def test_hash_to_scalar_fixture(hooks: Hooks, suite_directory: str, suite_number: int) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, "h2s.json")
    scalar = hooks.hash_to_scalar(
        suite_number, bytes.fromhex(fixture["message"]), bytes.fromhex(fixture["dst"])
    )
    assert scalar.hex() == fixture["scalar"]


def test_map_message_to_scalar_fixture(
    hooks: Hooks, suite_directory: str, suite_number: int
) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, "MapMessageToScalarAsHash.json")
    messages = [bytes.fromhex(case["message"]) for case in fixture["cases"]]
    expected = [case["scalar"] for case in fixture["cases"]]
    assert messages == [
        bytes.fromhex(message) for message in vector_files.load_json("bbs", "messages.json")
    ]

    scalars = hooks.messages_to_scalars(suite_number, messages)
    assert [scalar.hex() for scalar in scalars] == expected
    # The tag the fixture names is the one derived from the api_id.
    map_dst = hooks.api_id(suite_number) + b"MAP_MSG_TO_SCALAR_AS_HASH_"
    assert map_dst == bytes.fromhex(fixture["dst"])
    for message, scalar in zip(messages, expected, strict=True):
        assert hooks.hash_to_scalar(suite_number, message, map_dst).hex() == scalar


def test_messages_to_scalars_of_nothing_is_nothing(hooks: Hooks, suite_number: int) -> None:
    assert hooks.messages_to_scalars(suite_number, []) == []


def test_api_id(hooks: Hooks) -> None:
    assert hooks.api_id(0) == b"BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_"
    assert hooks.api_id(1) == b"BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_H2G_HM2S_"


def test_mocked_random_scalars_fixture(
    hooks: Hooks, suite_directory: str, suite_number: int
) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, "mockedRng.json")
    scalars = hooks.seeded_random_scalars(
        suite_number,
        bytes.fromhex(fixture["seed"]),
        bytes.fromhex(fixture["dst"]),
        int(fixture["count"]),
    )
    assert [scalar.hex() for scalar in scalars] == fixture["mockedScalars"]


@pytest.mark.parametrize(("suite", "largest"), [(0, XMD_MOCKED_SCALARS), (1, XOF_MOCKED_SCALARS)])
def test_mocked_random_scalars_count_limit(hooks: Hooks, suite: int, largest: int) -> None:
    # The draft: more than 170 scalars with SHA-256, or 1365 with SHAKE-256,
    # is INVALID, because expand_message cannot produce that much output.
    scalars = hooks.seeded_random_scalars(suite, b"seed", b"dst", largest)
    assert len(scalars) == largest
    assert all(len(scalar) == SCALAR_SIZE for scalar in scalars)
    with pytest.raises(pybbs.InvalidInputError):
        hooks.seeded_random_scalars(suite, b"seed", b"dst", largest + 1)
    with pytest.raises(pybbs.InvalidInputError):
        hooks.seeded_random_scalars(suite, b"seed", b"dst", 0)
