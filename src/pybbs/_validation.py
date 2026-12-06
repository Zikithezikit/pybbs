"""Argument checks shared by the public functions.

A wrong Python type raises TypeError. A value of the right type that the
operation cannot accept raises InvalidInputError. No message contains the
value that was rejected.
"""

from __future__ import annotations

from collections.abc import Sequence
from itertools import pairwise

from pybbs import _limits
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


def check_messages(name: str, value: object) -> list[bytes]:
    """Return the messages as a new list if value is a sequence of bytes.

    The copy keeps a caller from changing the sequence while it is used.
    bytes itself is a sequence, of ints, and is refused like str.
    """
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        msg = f"{name} must be a sequence of bytes, not {type(value).__name__}"
        raise TypeError(msg)
    return [check_bytes(f"each of the {name}", message) for message in value]


def messages_fit(messages: list[bytes]) -> bool:
    """Tell whether the number and the lengths of the messages are within the limits."""
    if len(messages) > _limits.MAX_MESSAGES:
        return False
    sizes = [len(message) for message in messages]
    return (
        max(sizes, default=0) <= _limits.MAX_MESSAGE_SIZE
        and sum(sizes) <= _limits.MAX_TOTAL_MESSAGE_SIZE
    )


def check_message_limits(name: str, messages: list[bytes]) -> None:
    """Raise InvalidInputError if there are too many messages or they are too long."""
    if not messages_fit(messages):
        msg = (
            f"{name} must be at most {_limits.MAX_MESSAGES} items of at most "
            f"{_limits.MAX_MESSAGE_SIZE} bytes each and {_limits.MAX_TOTAL_MESSAGE_SIZE} "
            "bytes in total"
        )
        raise InvalidInputError(msg)


def check_indexes(name: str, value: object) -> list[int]:
    """Return the indexes as a new list if value is a sequence of ints.

    bool is a subclass of int but never an index, so it is refused.
    """
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        msg = f"{name} must be a sequence of ints, not {type(value).__name__}"
        raise TypeError(msg)
    items = list(value)
    for item in items:
        if not isinstance(item, int) or isinstance(item, bool):
            msg = f"each of the {name} must be an int, not {type(item).__name__}"
            raise TypeError(msg)
    return items


def indexes_fit(indexes: list[int], message_count: int) -> bool:
    """Tell whether the indexes are strictly ascending and each below message_count.

    Unsorted input is refused, not sorted: the order is part of what the
    caller means.
    """
    return all(0 <= index < message_count for index in indexes) and all(
        first < second for first, second in pairwise(indexes)
    )


def check_index_values(name: str, indexes: list[int], message_count: int) -> None:
    """Raise InvalidInputError unless indexes_fit."""
    if not indexes_fit(indexes, message_count):
        msg = (
            f"{name} must be strictly ascending, without repeats, and each at least 0 "
            f"and below the number of messages, {message_count}"
        )
        raise InvalidInputError(msg)


def undisclosed_count(proof_size: int) -> int | None:
    """Return the number of undisclosed messages a proof of this length holds.

    None means the length is not 272 + 32 * U, or U is above the message
    limit.
    """
    extra = proof_size - _limits.PROOF_SIZE_FLOOR
    if extra < 0 or extra % _limits.SCALAR_SIZE != 0:
        return None
    count = extra // _limits.SCALAR_SIZE
    return count if count <= _limits.MAX_MESSAGES else None
