"""The ciphersuites of draft-irtf-cfrg-bbs-signatures."""

from __future__ import annotations

import enum


class Ciphersuite(enum.Enum):
    """A BBS ciphersuite. The value is the ciphersuite identifier of the draft."""

    BLS12_381_SHA_256 = "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_"
    BLS12_381_SHAKE_256 = "BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_"


# The numbers the native module uses, as in src/core/ciphersuite.hpp.
NATIVE_NUMBERS = {
    Ciphersuite.BLS12_381_SHA_256: 0,
    Ciphersuite.BLS12_381_SHAKE_256: 1,
}
