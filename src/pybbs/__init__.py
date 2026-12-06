"""BBS signatures (draft-irtf-cfrg-bbs-signatures)."""

from __future__ import annotations

from pybbs import _native
from pybbs._errors import (
    BbsError,
    InternalError,
    InvalidInputError,
    InvalidSignatureError,
    KeyMismatchError,
    RandomnessError,
    SelfTestError,
)
from pybbs._version import __version__

__all__ = [
    "BbsError",
    "InternalError",
    "InvalidInputError",
    "InvalidSignatureError",
    "KeyMismatchError",
    "RandomnessError",
    "SelfTestError",
    "__version__",
]

# Refuse to load a build whose known-answer tests fail. SelfTestError is an
# ImportError, so the import itself fails.
_native.self_test()
