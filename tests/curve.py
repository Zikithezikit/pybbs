"""Just enough BLS12-381 arithmetic to build adversarial point encodings.

The tests need points with a known defect: off the curve, or on the curve
but outside the prime-order subgroup. This module finds x coordinates of
either kind and writes them in the compressed form of the draft (appendix
B.2.1). It is independent of blst.
"""

from __future__ import annotations

FIELD_PRIME = int(
    "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
    "1eabfffeb153ffffb9feffffffffaaab",
    16,
)
GROUP_ORDER = int("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)
FIELD_SIZE = 48
COMPRESSED_FLAG = 0x80
INFINITY_FLAG = 0x40
SIGN_FLAG = 0x20

Fp2 = tuple[int, int]


def is_square(value: int) -> bool:
    """Whether value is a square modulo the field prime."""
    return value == 0 or pow(value, (FIELD_PRIME - 1) // 2, FIELD_PRIME) == 1


def g1_x_is_on_curve(x: int) -> bool:
    """Whether some y satisfies y^2 = x^3 + 4."""
    return is_square((pow(x, 3, FIELD_PRIME) + 4) % FIELD_PRIME)


def fp2_multiply(a: Fp2, b: Fp2) -> Fp2:
    """Multiply in Fp2 = Fp[i] / (i^2 + 1)."""
    return (
        (a[0] * b[0] - a[1] * b[1]) % FIELD_PRIME,
        (a[0] * b[1] + a[1] * b[0]) % FIELD_PRIME,
    )


def g2_x_is_on_curve(x: Fp2) -> bool:
    """Whether some y in Fp2 satisfies y^2 = x^3 + 4 (1 + i)."""
    cube = fp2_multiply(fp2_multiply(x, x), x)
    right = ((cube[0] + 4) % FIELD_PRIME, (cube[1] + 4) % FIELD_PRIME)
    # An element of Fp2 is a square exactly when its norm is a square in Fp.
    return is_square((right[0] * right[0] + right[1] * right[1]) % FIELD_PRIME)


def compress_g1(x: int, *, flags: int = COMPRESSED_FLAG) -> bytes:
    """Write x as a compressed G1 encoding with the given flag bits."""
    encoded = bytearray(x.to_bytes(FIELD_SIZE, "big"))
    encoded[0] |= flags
    return bytes(encoded)


def compress_g2(x: Fp2, *, flags: int = COMPRESSED_FLAG) -> bytes:
    """Write x = x0 + x1 i as a compressed G2 encoding: x1, then x0."""
    encoded = bytearray(x[1].to_bytes(FIELD_SIZE, "big") + x[0].to_bytes(FIELD_SIZE, "big"))
    encoded[0] |= flags
    return bytes(encoded)


def g1_x_values(*, on_curve: bool, count: int) -> list[int]:
    """Return the first small x coordinates that are, or are not, on E1."""
    return [x for x in range(1, 200) if g1_x_is_on_curve(x) is on_curve][:count]


def g2_x_values(*, on_curve: bool, count: int) -> list[Fp2]:
    """Return the first small x coordinates that are, or are not, on E2."""
    candidates = [(x0, 1) for x0 in range(1, 200)]
    return [x for x in candidates if g2_x_is_on_curve(x) is on_curve][:count]
