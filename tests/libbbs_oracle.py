"""ctypes access to libbbs, the second implementation used as an oracle.

The library is built by scripts/check.sh (CMake option PYBBS_BUILD_ORACLE)
from the commit pinned in tests/vectors/manifest.json. It is test-only and
runs on POSIX systems.
"""

from __future__ import annotations

import ctypes
import itertools
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LIBRARY = ROOT / "build" / "dev" / "oracle" / "libbbs_oracle.so"
LIBRARY_ENVIRONMENT_VARIABLE = "PYBBS_ORACLE_LIBRARY"

SECRET_KEY_SIZE = 32
PUBLIC_KEY_SIZE = 96
SIGNATURE_SIZE = 80
PROOF_SIZE_FLOOR = 272
SCALAR_SIZE = 32
BBS_OK = 0

SUITE_SYMBOLS = {
    "bls12-381-sha-256": "bbs_sha256_ciphersuite",
    "bls12-381-shake-256": "bbs_shake256_ciphersuite",
}
CIPHERSUITE_IDS = {
    "bls12-381-sha-256": b"BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_",
    "bls12-381-shake-256": b"BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_",
}


class OracleError(Exception):
    """libbbs reported an error where the test expected success."""


class _Message(ctypes.Structure):
    """bbs_message and bbs_out_message: a pointer and a length, by value."""

    _fields_ = (("loc", ctypes.c_void_p), ("len", ctypes.c_size_t))


def _message(data: bytes) -> tuple[_Message, ctypes.Array[ctypes.c_char]]:
    """Wrap bytes for the call. The buffer must outlive the call."""
    buffer = ctypes.create_string_buffer(data, len(data))
    return _Message(ctypes.cast(buffer, ctypes.c_void_p), len(data)), buffer


class Oracle:
    """libbbs for one ciphersuite."""

    def __init__(self, suite_directory: str) -> None:
        """Load the library and select the ciphersuite."""
        library_path = Path(os.environ.get(LIBRARY_ENVIRONMENT_VARIABLE, DEFAULT_LIBRARY))
        if not library_path.exists():
            msg = f"{library_path} is missing; scripts/check.sh builds it"
            raise OracleError(msg)
        self._library = ctypes.CDLL(str(library_path))
        self._suite = ctypes.c_void_p.in_dll(self._library, SUITE_SYMBOLS[suite_directory])
        self._default_key_dst = CIPHERSUITE_IDS[suite_directory] + b"KEYGEN_DST_"

    def keygen(
        self, key_material: bytes, key_info: bytes = b"", key_dst: bytes | None = None
    ) -> bytes:
        """Return the secret key for the key material. Needs 32 bytes or more."""
        secret_key = ctypes.create_string_buffer(SECRET_KEY_SIZE)
        material, _keep1 = _message(key_material)
        info, _keep2 = _message(key_info)
        dst, _keep3 = _message(self._default_key_dst if key_dst is None else key_dst)
        function = self._library.bbs_keygen
        function.argtypes = (ctypes.c_void_p, ctypes.c_char_p, _Message, _Message, _Message)
        function.restype = ctypes.c_int
        self._expect_ok(function(self._suite, secret_key, material, info, dst))
        return secret_key.raw

    def sk_to_pk(self, secret_key: bytes) -> bytes:
        """Return the public key of a secret key."""
        public_key = ctypes.create_string_buffer(PUBLIC_KEY_SIZE)
        function = self._library.bbs_sk_to_pk
        function.argtypes = (ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p)
        function.restype = ctypes.c_int
        self._expect_ok(function(self._suite, secret_key, public_key))
        return public_key.raw

    def sign(
        self, secret_key: bytes, public_key: bytes, header: bytes, messages: list[bytes]
    ) -> bytes:
        """Return the signature over the header and messages."""
        signature = ctypes.create_string_buffer(SIGNATURE_SIZE)
        header_message, _keep = _message(header)
        array, _buffers = self._message_array(messages)
        function = self._library.bbs_sign
        function.argtypes = (
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            _Message,
            ctypes.c_void_p,
            ctypes.c_size_t,
        )
        function.restype = ctypes.c_int
        status = function(
            self._suite, secret_key, public_key, signature, header_message, array, len(messages)
        )
        self._expect_ok(status)
        return signature.raw

    def verify(
        self, public_key: bytes, signature: bytes, header: bytes, messages: list[bytes]
    ) -> bool:
        """Return whether libbbs accepts the signature."""
        if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:
            return False
        header_message, _keep = _message(header)
        array, _buffers = self._message_array(messages)
        function = self._library.bbs_verify
        function.argtypes = (
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            _Message,
            ctypes.c_void_p,
            ctypes.c_size_t,
        )
        function.restype = ctypes.c_int
        status: int = function(
            self._suite, public_key, signature, header_message, array, len(messages)
        )
        return status == BBS_OK

    def proof_gen(  # noqa: PLR0913, PLR0917 - mirrors the draft's parameter list
        self,
        public_key: bytes,
        signature: bytes,
        header: bytes,
        presentation_header: bytes,
        messages: list[bytes],
        disclosed_indexes: list[int],
    ) -> bytes:
        """Return a fresh proof for the given disclosure."""
        size = PROOF_SIZE_FLOOR + SCALAR_SIZE * (len(messages) - len(disclosed_indexes))
        proof = ctypes.create_string_buffer(size)
        out = _Message(ctypes.cast(proof, ctypes.c_void_p), size)
        header_message, _keep1 = _message(header)
        presentation_message, _keep2 = _message(presentation_header)
        indexes = (ctypes.c_size_t * len(disclosed_indexes))(*disclosed_indexes)
        array, _buffers = self._message_array(messages)
        function = self._library.bbs_proof_gen
        function.argtypes = (
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            _Message,
            _Message,
            _Message,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        )
        function.restype = ctypes.c_int
        status = function(
            self._suite,
            public_key,
            signature,
            out,
            header_message,
            presentation_message,
            indexes,
            len(disclosed_indexes),
            array,
            len(messages),
        )
        self._expect_ok(status)
        return proof.raw

    def proof_verify(  # noqa: PLR0913, PLR0917 - mirrors the draft's parameter list
        self,
        public_key: bytes,
        proof: bytes,
        header: bytes,
        presentation_header: bytes,
        disclosed_messages: list[bytes],
        disclosed_indexes: list[int],
    ) -> bool:
        """Return whether libbbs accepts the proof.

        libbbs wants one entry per signed message. The total is taken from the
        proof length, as the draft does, and undisclosed slots stay empty.
        """
        undisclosed, remainder = divmod(len(proof) - PROOF_SIZE_FLOOR, SCALAR_SIZE)
        total = undisclosed + len(disclosed_indexes)
        preconditions = (
            len(public_key) == PUBLIC_KEY_SIZE
            and len(proof) >= PROOF_SIZE_FLOOR
            and remainder == 0
            and len(disclosed_messages) == len(disclosed_indexes)
            and all(0 <= index < total for index in disclosed_indexes)
            and all(a < b for a, b in itertools.pairwise(disclosed_indexes))
        )
        if not preconditions:
            # libbbs leaves these checks to its caller.
            return False
        slots = [b""] * total
        for index, message in zip(disclosed_indexes, disclosed_messages, strict=True):
            slots[index] = message
        proof_message, _keep1 = _message(proof)
        header_message, _keep2 = _message(header)
        presentation_message, _keep3 = _message(presentation_header)
        indexes = (ctypes.c_size_t * len(disclosed_indexes))(*disclosed_indexes)
        array, _buffers = self._message_array(slots)
        function = self._library.bbs_proof_verify
        function.argtypes = (
            ctypes.c_void_p,
            ctypes.c_char_p,
            _Message,
            _Message,
            _Message,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        )
        function.restype = ctypes.c_int
        status: int = function(
            self._suite,
            public_key,
            proof_message,
            header_message,
            presentation_message,
            indexes,
            len(disclosed_indexes),
            array,
            total,
        )
        return status == BBS_OK

    @staticmethod
    def _message_array(
        messages: list[bytes],
    ) -> tuple[ctypes.Array[_Message], list[ctypes.Array[ctypes.c_char]]]:
        """Build a C array of bbs_message and the buffers that back it."""
        wrapped = [_message(message) for message in messages]
        array = (_Message * len(messages))(*(item[0] for item in wrapped))
        return array, [item[1] for item in wrapped]

    @staticmethod
    def _expect_ok(status: int) -> None:
        """Raise if libbbs did not return BBS_OK."""
        if status != BBS_OK:
            msg = f"libbbs returned {status}"
            raise OracleError(msg)
