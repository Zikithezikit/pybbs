"""Encodings that every decoder has to refuse, and the valid ones they are made from."""

from __future__ import annotations

import curve
import vector_files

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
