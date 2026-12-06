"""Sign and Verify of the draft (sections 3.5.1 and 3.5.2)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pybbs import _limits, _native
from pybbs._validation import (
    check_bytes,
    check_ciphersuite,
    check_message_limits,
    check_messages,
    check_secret,
    check_size,
    messages_fit,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pybbs._ciphersuite import Ciphersuite


def sign(
    secret_key: bytes | bytearray,
    public_key: bytes,
    messages: Sequence[bytes],
    *,
    header: bytes = b"",
    ciphersuite: Ciphersuite,
) -> bytes:
    """Sign a list of messages and a header (Sign).

    public_key has to be the public key of secret_key, as sk_to_pk returns
    it. messages is a list or tuple of bytes and may be empty. The header is
    signed with the messages; unlike a message, a proof always reveals it.

    Returns the 80-byte signature. The same inputs always give the same
    signature.

    Raises KeyMismatchError if public_key does not belong to secret_key, and
    InvalidInputError for a key of the wrong length or value and for inputs
    over the limits.
    """
    suite = check_ciphersuite(ciphersuite)
    check_secret("secret_key", secret_key)
    check_size(
        "secret_key",
        secret_key,
        minimum=_limits.SECRET_KEY_SIZE,
        maximum=_limits.SECRET_KEY_SIZE,
    )
    check_bytes("public_key", public_key)
    check_size(
        "public_key",
        public_key,
        minimum=_limits.PUBLIC_KEY_SIZE,
        maximum=_limits.PUBLIC_KEY_SIZE,
    )
    check_bytes("header", header)
    check_size("header", header, minimum=0, maximum=_limits.MAX_HEADER_SIZE)
    items = check_messages("messages", messages)
    check_message_limits("messages", items)
    return _native.sign(suite, secret_key, public_key, header, items)


def verify(
    public_key: bytes,
    signature: bytes,
    messages: Sequence[bytes],
    *,
    header: bytes = b"",
    ciphersuite: Ciphersuite,
) -> bool:
    """Check a signature over a list of messages and a header (Verify).

    The messages have to be the signed ones, in the same order, and the
    header the signed one.

    Returns True if the signature is valid and False in every other case.
    That includes a malformed public key or signature and inputs over the
    limits: those come from the other party, so they are not errors. Only an
    argument of the wrong type raises, with TypeError.
    """
    suite = check_ciphersuite(ciphersuite)
    check_bytes("public_key", public_key)
    check_bytes("signature", signature)
    check_bytes("header", header)
    items = check_messages("messages", messages)
    if (
        len(public_key) != _limits.PUBLIC_KEY_SIZE
        or len(signature) != _limits.SIGNATURE_SIZE
        or len(header) > _limits.MAX_HEADER_SIZE
        or not messages_fit(items)
    ):
        return False
    return _native.verify(suite, public_key, signature, header, items)
