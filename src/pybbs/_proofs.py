"""ProofGen and ProofVerify of the draft (sections 3.5.3 and 3.5.4)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pybbs import _limits, _native
from pybbs._validation import (
    check_bytes,
    check_ciphersuite,
    check_index_values,
    check_indexes,
    check_message_limits,
    check_messages,
    check_size,
    indexes_fit,
    messages_fit,
    undisclosed_count,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pybbs._ciphersuite import Ciphersuite


def proof_gen(  # noqa: PLR0913 - the draft's inputs, most of them keyword-only
    public_key: bytes,
    signature: bytes,
    messages: Sequence[bytes],
    disclosed_indexes: Sequence[int],
    *,
    header: bytes = b"",
    presentation_header: bytes = b"",
    ciphersuite: Ciphersuite,
) -> bytes:
    """Prove knowledge of a signature and disclose some of its messages (ProofGen).

    messages and header are the signed ones. disclosed_indexes lists the
    positions of the messages the proof reveals, from 0, strictly ascending.
    The proof also signs presentation_header, which the holder chooses, for
    example a nonce from the verifier.

    The signature is verified first. Each call draws fresh random scalars
    from the operating system, so two proofs of the same signature differ
    and cannot be linked.

    Returns the proof: 272 bytes plus 32 for each undisclosed message.

    Raises InvalidSignatureError if the signature does not verify,
    InvalidInputError for a malformed key or signature, bad indexes and
    inputs over the limits, and RandomnessError if the operating system
    cannot provide random bytes.
    """
    suite = check_ciphersuite(ciphersuite)
    check_bytes("public_key", public_key)
    check_bytes("signature", signature)
    check_bytes("header", header)
    check_bytes("presentation_header", presentation_header)
    items = check_messages("messages", messages)
    indexes = check_indexes("disclosed_indexes", disclosed_indexes)
    size = _limits.PUBLIC_KEY_SIZE
    check_size("public_key", public_key, minimum=size, maximum=size)
    size = _limits.SIGNATURE_SIZE
    check_size("signature", signature, minimum=size, maximum=size)
    check_size("header", header, minimum=0, maximum=_limits.MAX_HEADER_SIZE)
    check_size(
        "presentation_header",
        presentation_header,
        minimum=0,
        maximum=_limits.MAX_PRESENTATION_HEADER_SIZE,
    )
    check_message_limits("messages", items)
    check_index_values("disclosed_indexes", indexes, len(items))
    return _native.proof_gen(
        suite, public_key, signature, header, presentation_header, items, indexes
    )


def proof_verify(  # noqa: PLR0913 - the draft's inputs, most of them keyword-only
    public_key: bytes,
    proof: bytes,
    disclosed_messages: Sequence[bytes],
    disclosed_indexes: Sequence[int],
    *,
    header: bytes = b"",
    presentation_header: bytes = b"",
    ciphersuite: Ciphersuite,
) -> bool:
    """Check a proof and the messages it discloses (ProofVerify).

    disclosed_messages are the revealed messages, in the order of their
    positions in disclosed_indexes, which must be the indexes the proof was
    made for. header and presentation_header must be the ones the proof
    signs.

    Returns True if the proof is valid and False in every other case. That
    includes a malformed public key or proof, bad indexes and inputs over
    the limits: those come from the other party, so they are not errors.
    Only an argument of the wrong type raises, with TypeError.
    """
    suite = check_ciphersuite(ciphersuite)
    check_bytes("public_key", public_key)
    check_bytes("proof", proof)
    check_bytes("header", header)
    check_bytes("presentation_header", presentation_header)
    items = check_messages("disclosed_messages", disclosed_messages)
    indexes = check_indexes("disclosed_indexes", disclosed_indexes)
    # The message count the proof implies is checked before anything else.
    undisclosed = undisclosed_count(len(proof))
    if undisclosed is None:
        return False
    message_count = undisclosed + len(indexes)
    if (
        message_count > _limits.MAX_MESSAGES
        or len(public_key) != _limits.PUBLIC_KEY_SIZE
        or len(items) != len(indexes)
        or len(header) > _limits.MAX_HEADER_SIZE
        or len(presentation_header) > _limits.MAX_PRESENTATION_HEADER_SIZE
        or not messages_fit(items)
        or not indexes_fit(indexes, message_count)
    ):
        return False
    return _native.proof_verify(
        suite, public_key, proof, header, presentation_header, items, indexes
    )
