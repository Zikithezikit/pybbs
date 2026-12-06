"""The decoders of public keys, signatures and proofs.

Each hook decodes and encodes again. A valid encoding comes back unchanged,
so the encodings are canonical, and anything else raises InvalidInputError.
"""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING

import curve
import pytest
import vector_files
from hypothesis import given
from hypothesis import strategies as st

import pybbs

if TYPE_CHECKING:
    from native_hooks import Hooks

pytestmark = pytest.mark.hooks

POINT_SIZE = 48
SCALAR_SIZE = 32
PUBLIC_KEY_SIZE = 96
SIGNATURE_SIZE = 80
PROOF_SIZE_FLOOR = 272
MAX_MESSAGES = 65_535
BAD_SCALARS = [0, curve.GROUP_ORDER, curve.GROUP_ORDER + 1, 2**256 - 1]
GOOD_SCALARS = [1, 2, curve.GROUP_ORDER - 1]


def scalar(value: int) -> bytes:
    return value.to_bytes(SCALAR_SIZE, "big")


def fixture_public_key() -> bytes:
    fixture = vector_files.bbs_fixture("bls12-381-sha-256", "keypair.json")
    return bytes.fromhex(fixture["keyPair"]["publicKey"])


def fixture_signature() -> bytes:
    fixture = vector_files.bbs_fixture("bls12-381-sha-256", "signature/signature001.json")
    return bytes.fromhex(fixture["signature"])


def fixture_proofs() -> list[bytes]:
    return [
        bytes.fromhex(vector_files.bbs_fixture(suite, name)["proof"])
        for suite in vector_files.SUITE_DIRECTORIES
        for name in vector_files.bbs_fixture_names("proof")
    ]


def bad_g1_points() -> dict[str, bytes]:
    valid = fixture_signature()[:POINT_SIZE]
    on_curve = curve.g1_x_values(on_curve=True, count=3)
    off_curve = curve.g1_x_values(on_curve=False, count=3)
    points = {
        "identity": curve.compress_g1(0, flags=curve.COMPRESSED_FLAG | curve.INFINITY_FLAG),
        "identity with the sign bit": curve.compress_g1(
            0, flags=curve.COMPRESSED_FLAG | curve.INFINITY_FLAG | curve.SIGN_FLAG
        ),
        "identity with a non-zero x": curve.compress_g1(
            1, flags=curve.COMPRESSED_FLAG | curve.INFINITY_FLAG
        ),
        "uncompressed flag": bytes([valid[0] & 0x7F]) + valid[1:],
        "infinity flag on a point": bytes([valid[0] | curve.INFINITY_FLAG]) + valid[1:],
        "all zero": bytes(POINT_SIZE),
        "x equal to p": curve.compress_g1(curve.FIELD_PRIME),
        "x above p": bytes([0x9F]) + b"\xff" * (POINT_SIZE - 1),
    }
    for x in on_curve:
        points[f"on the curve, outside G1, x={x}"] = curve.compress_g1(x)
        points[f"on the curve, outside G1, x={x}, other y"] = curve.compress_g1(
            x, flags=curve.COMPRESSED_FLAG | curve.SIGN_FLAG
        )
    for x in off_curve:
        points[f"off the curve, x={x}"] = curve.compress_g1(x)
    return points


def bad_g2_points() -> dict[str, bytes]:
    valid = fixture_public_key()
    points = {
        "identity": curve.compress_g2((0, 0), flags=curve.COMPRESSED_FLAG | curve.INFINITY_FLAG),
        "identity with a non-zero x": curve.compress_g2(
            (1, 0), flags=curve.COMPRESSED_FLAG | curve.INFINITY_FLAG
        ),
        "uncompressed flag": bytes([valid[0] & 0x7F]) + valid[1:],
        "infinity flag on a point": bytes([valid[0] | curve.INFINITY_FLAG]) + valid[1:],
        "all zero": bytes(PUBLIC_KEY_SIZE),
        "x1 equal to p": curve.compress_g2((1, curve.FIELD_PRIME)),
        "x0 equal to p": curve.compress_g2((curve.FIELD_PRIME, 1)),
        "all ones": bytes([0x9F]) + b"\xff" * (PUBLIC_KEY_SIZE - 1),
    }
    for x in curve.g2_x_values(on_curve=True, count=3):
        points[f"on the curve, outside G2, x={x}"] = curve.compress_g2(x)
    for x in curve.g2_x_values(on_curve=False, count=3):
        points[f"off the curve, x={x}"] = curve.compress_g2(x)
    return points


def test_the_adversarial_points_are_what_their_names_say() -> None:
    assert len(curve.g1_x_values(on_curve=True, count=3)) == 3
    assert len(curve.g1_x_values(on_curve=False, count=3)) == 3
    assert len(curve.g2_x_values(on_curve=True, count=3)) == 3
    assert len(curve.g2_x_values(on_curve=False, count=3)) == 3
    # The generator of G1 has x = 0x17f1d3a7..., which is on the curve.
    generator_x = int(
        "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
        "6c55e83ff97a1aeffb3af00adb22c6bb",
        16,
    )
    assert curve.g1_x_is_on_curve(generator_x)


def test_valid_public_keys_round_trip(hooks: Hooks) -> None:
    for suite in vector_files.SUITE_DIRECTORIES:
        key = bytes.fromhex(vector_files.bbs_fixture(suite, "keypair.json")["keyPair"]["publicKey"])
        assert hooks.recode_public_key(key) == key
    for value in GOOD_SCALARS:
        key = pybbs.sk_to_pk(scalar(value))
        assert hooks.recode_public_key(key) == key


@pytest.mark.parametrize("name", sorted(bad_g2_points()))
def test_bad_public_key_is_refused(hooks: Hooks, name: str) -> None:
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_public_key(bad_g2_points()[name])


@pytest.mark.parametrize("size", [0, 48, 95, 97, 192])
def test_public_key_of_another_length_is_refused(hooks: Hooks, size: int) -> None:
    key = (fixture_public_key() * 2)[:size]
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_public_key(key)


def test_valid_signatures_round_trip(hooks: Hooks) -> None:
    point = fixture_signature()[:POINT_SIZE]
    assert hooks.recode_signature(fixture_signature()) == fixture_signature()
    for value in GOOD_SCALARS:
        signature = point + scalar(value)
        assert hooks.recode_signature(signature) == signature


@pytest.mark.parametrize("name", sorted(bad_g1_points()))
def test_signature_with_a_bad_point_is_refused(hooks: Hooks, name: str) -> None:
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_signature(bad_g1_points()[name] + scalar(1))


@pytest.mark.parametrize("value", BAD_SCALARS)
def test_signature_with_a_bad_scalar_is_refused(hooks: Hooks, value: int) -> None:
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_signature(fixture_signature()[:POINT_SIZE] + scalar(value))


@pytest.mark.parametrize("size", [0, 48, 79, 81, 112])
def test_signature_of_another_length_is_refused(hooks: Hooks, size: int) -> None:
    signature = (fixture_signature() + bytes([1]) * 32)[:size]
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_signature(signature)


def make_proof(hooks: Hooks, undisclosed: int) -> bytes:
    points = hooks.create_generators(0, 3, 0)
    return b"".join(points) + scalar(1) * (4 + undisclosed)


def test_fixture_proofs_round_trip(hooks: Hooks) -> None:
    proofs = fixture_proofs()
    assert len(proofs) == 30
    for proof in proofs:
        assert hooks.recode_proof(proof) == proof


@pytest.mark.parametrize("undisclosed", [0, 1, 2, 17])
def test_valid_proofs_round_trip(hooks: Hooks, undisclosed: int) -> None:
    proof = make_proof(hooks, undisclosed)
    assert len(proof) == PROOF_SIZE_FLOOR + SCALAR_SIZE * undisclosed
    assert hooks.recode_proof(proof) == proof


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("name", sorted(bad_g1_points()))
def test_proof_with_a_bad_point_is_refused(hooks: Hooks, position: int, name: str) -> None:
    proof = bytearray(make_proof(hooks, 2))
    proof[position * POINT_SIZE : (position + 1) * POINT_SIZE] = bad_g1_points()[name]
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_proof(bytes(proof))


@pytest.mark.parametrize("position", range(6))
@pytest.mark.parametrize("value", BAD_SCALARS)
def test_proof_with_a_bad_scalar_is_refused(hooks: Hooks, position: int, value: int) -> None:
    # Positions 0 to 2 are e^, r1^ and r3^, 3 and 4 the undisclosed messages
    # and 5 the challenge.
    proof = bytearray(make_proof(hooks, 2))
    start = 3 * POINT_SIZE + position * SCALAR_SIZE
    proof[start : start + SCALAR_SIZE] = scalar(value)
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_proof(bytes(proof))


@pytest.mark.parametrize("delta", [-272, -33, -32, -1, 1, 31, 33])
def test_proof_of_a_length_that_is_not_272_plus_32_u_is_refused(hooks: Hooks, delta: int) -> None:
    proof = make_proof(hooks, 2) + scalar(1) * 2
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_proof(proof[: PROOF_SIZE_FLOOR + delta])


def test_proof_size_limit(hooks: Hooks) -> None:
    largest = make_proof(hooks, MAX_MESSAGES)
    assert hooks.recode_proof(largest) == largest
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_proof(largest + scalar(1))


@given(data=st.binary(min_size=PUBLIC_KEY_SIZE, max_size=PUBLIC_KEY_SIZE))
def test_random_octets_are_not_a_public_key(hooks: Hooks, data: bytes) -> None:
    with pytest.raises(pybbs.InvalidInputError):
        hooks.recode_public_key(data)


def test_flipping_a_bit_of_a_public_key(hooks: Hooks) -> None:
    key = fixture_public_key()
    sign_bit = 5  # of the first octet: flipping it gives the negated point
    for position in range(PUBLIC_KEY_SIZE * 8):
        changed = bytearray(key)
        changed[position // 8] ^= 1 << (position % 8)
        if position == sign_bit:
            assert hooks.recode_public_key(bytes(changed)) == changed
            continue
        with pytest.raises(pybbs.InvalidInputError):
            hooks.recode_public_key(bytes(changed))


@given(data=st.binary(max_size=PROOF_SIZE_FLOOR + 3 * SCALAR_SIZE))
def test_decoders_accept_only_canonical_encodings(hooks: Hooks, data: bytes) -> None:
    for recode in (hooks.recode_public_key, hooks.recode_signature, hooks.recode_proof):
        with contextlib.suppress(pybbs.InvalidInputError):
            assert recode(data) == data
