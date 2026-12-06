"""BBS signatures (draft-irtf-cfrg-bbs-signatures)."""

from __future__ import annotations

from pybbs import _native
from pybbs._ciphersuite import Ciphersuite
from pybbs._errors import (
    BbsError,
    InternalError,
    InvalidInputError,
    InvalidSignatureError,
    KeyMismatchError,
    RandomnessError,
    SelfTestError,
)
from pybbs._keys import generate_secret_key, keygen, sk_to_pk
from pybbs._proofs import proof_gen, proof_verify
from pybbs._signatures import sign, verify
from pybbs._typed import PublicKey, SecretKey
from pybbs._version import __version__

__all__ = [
    "BbsError",
    "Ciphersuite",
    "InternalError",
    "InvalidInputError",
    "InvalidSignatureError",
    "KeyMismatchError",
    "PublicKey",
    "RandomnessError",
    "SecretKey",
    "SelfTestError",
    "__version__",
    "generate_secret_key",
    "keygen",
    "proof_gen",
    "proof_verify",
    "sign",
    "sk_to_pk",
    "verify",
]

# Refuse to load a build whose known-answer tests fail. SelfTestError is an
# ImportError, so the import itself fails.
_native.self_test()
