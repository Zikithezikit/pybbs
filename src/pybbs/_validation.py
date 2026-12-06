"""Argument checks shared by the public functions.

A wrong Python type raises TypeError. A value of the right type that the
operation cannot accept raises InvalidInputError. No message contains the
value that was rejected.
"""

from __future__ import annotations

from pybbs._ciphersuite import NATIVE_NUMBERS, Ciphersuite
from pybbs._errors import InvalidInputError


def check_bytes(name: str, value: object) -> bytes:
    """Return value if it is bytes. Public inputs are bytes and nothing else."""
    if not isinstance(value, bytes):
        msg = f"{name} must be bytes, not {type(value).__name__}"
        raise TypeError(msg)
    return value


def check_secret(name: str, value: object) -> bytes | bytearray:
    """Return value if it is bytes or bytearray.

    A caller who needs to wipe a secret after use can pass a bytearray.
    """
    if not isinstance(value, (bytes, bytearray)):
        msg = f"{name} must be bytes or bytearray, not {type(value).__name__}"
        raise TypeError(msg)
    return value


def check_size(name: str, value: bytes | bytearray, *, minimum: int, maximum: int) -> None:
    """Raise InvalidInputError unless minimum <= len(value) <= maximum."""
    size = len(value)
    if size < minimum or size > maximum:
        if minimum == maximum:
            msg = f"{name} must be {minimum} bytes long, not {size}"
        else:
            msg = f"{name} must be {minimum} to {maximum} bytes long, not {size}"
        raise InvalidInputError(msg)


def check_ciphersuite(value: object) -> int:
    """Return the native module's number for a Ciphersuite."""
    if not isinstance(value, Ciphersuite):
        msg = f"ciphersuite must be a pybbs.Ciphersuite, not {type(value).__name__}"
        raise TypeError(msg)
    return NATIVE_NUMBERS[value]
