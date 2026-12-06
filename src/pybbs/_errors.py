"""Exceptions raised by pybbs."""

from __future__ import annotations


class BbsError(Exception):
    """Base class of every exception pybbs raises itself.

    Wrong argument types raise the built-in ``TypeError`` instead.
    """


class InvalidInputError(BbsError, ValueError):
    """An argument has the right type but an unacceptable value.

    Examples are a secret key of the wrong length, key material that is too
    short, an index that is out of range, or an input larger than the limits
    pybbs enforces.
    """


class KeyMismatchError(InvalidInputError):
    """The public key passed to ``sign`` does not belong to the secret key."""


class InvalidSignatureError(BbsError):
    """``proof_gen`` was given a signature that does not verify."""


class RandomnessError(BbsError):
    """The operating system could not provide random bytes."""


class InternalError(BbsError):
    """An internal check failed. This points to a bug in pybbs."""


class SelfTestError(BbsError, ImportError):
    """A known-answer self-test failed while the package was imported."""
