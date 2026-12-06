"""Key generation: KeyGen and SkToPk of the draft (section 3.4)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pybbs import _limits, _native
from pybbs._validation import check_bytes, check_ciphersuite, check_secret, check_size

if TYPE_CHECKING:
    from pybbs._ciphersuite import Ciphersuite


def keygen(
    key_material: bytes | bytearray,
    *,
    key_info: bytes = b"",
    key_dst: bytes | None = None,
    ciphersuite: Ciphersuite,
) -> bytes:
    """Derive a secret key from secret key material (KeyGen).

    key_material is 32 to 65535 bytes that are random and infeasible to
    guess. key_info, at most 65535 bytes, derives distinct keys from the same
    material. key_dst is the domain separation tag, 1 to 255 bytes; None
    selects the default of the ciphersuite.

    Returns the 32-byte secret key. The same inputs always give the same key.
    Raises InvalidInputError for a length outside these ranges.
    """
    suite = check_ciphersuite(ciphersuite)
    check_secret("key_material", key_material)
    check_size(
        "key_material",
        key_material,
        minimum=_limits.MIN_KEY_MATERIAL_SIZE,
        maximum=_limits.MAX_KEY_MATERIAL_SIZE,
    )
    check_bytes("key_info", key_info)
    check_size("key_info", key_info, minimum=0, maximum=_limits.MAX_KEY_INFO_SIZE)
    if key_dst is not None:
        check_bytes("key_dst", key_dst)
        check_size("key_dst", key_dst, minimum=1, maximum=_limits.MAX_KEY_DST_SIZE)
    return _native.keygen(suite, key_material, key_info, key_dst)


def generate_secret_key(*, ciphersuite: Ciphersuite) -> bytes:
    """Create a new secret key from 32 random bytes of the operating system.

    The random bytes are drawn and used inside the native module. Returns the
    32-byte secret key. Raises RandomnessError if the operating system cannot
    provide random bytes.
    """
    return _native.generate_secret_key(check_ciphersuite(ciphersuite))


def sk_to_pk(secret_key: bytes | bytearray) -> bytes:
    """Compute the public key of a secret key (SkToPk).

    Returns the 96-byte public key. The result does not depend on the
    ciphersuite. Raises InvalidInputError unless secret_key is 32 bytes that
    encode an integer from 1 to r - 1.
    """
    check_secret("secret_key", secret_key)
    check_size(
        "secret_key",
        secret_key,
        minimum=_limits.SECRET_KEY_SIZE,
        maximum=_limits.SECRET_KEY_SIZE,
    )
    return _native.sk_to_pk(secret_key)
