"""The typed layer: SecretKey and PublicKey carry their ciphersuite."""

from __future__ import annotations

import functools
import hmac
from typing import TYPE_CHECKING, NoReturn, Self

from pybbs import _keys, _limits, _native, _proofs, _signatures
from pybbs._validation import (
    check_bytes,
    check_ciphersuite,
    check_indexes,
    check_messages,
    check_secret,
    check_size,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pybbs._ciphersuite import Ciphersuite


class _Frozen:
    """Immutability shared by the key types. A copy is the object itself."""

    __slots__ = ()

    def __setattr__(self, name: str, value: object) -> NoReturn:
        """Refuse every change."""
        msg = f"{type(self).__name__} is immutable"
        raise AttributeError(msg)

    def __delattr__(self, name: str) -> NoReturn:
        """Refuse every change."""
        msg = f"{type(self).__name__} is immutable"
        raise AttributeError(msg)

    def __copy__(self) -> Self:
        """Return the same object, since it is immutable."""
        return self

    def __deepcopy__(self, memo: dict[int, object]) -> Self:
        """Return the same object, since it is immutable."""
        return self


class SecretKey(_Frozen):
    """A BBS secret key and the ciphersuite it is used with.

    The key never appears in the repr, the object cannot be pickled,
    equality runs in constant time, and the object is immutable and not
    hashable. The key is held in a bytearray that is zeroed when the object
    is freed. Other copies, such as the bytes the key was made from or the
    ones to_bytes returns, are ordinary Python objects that cannot be wiped.
    """

    __slots__ = ("_public_key", "_secret", "ciphersuite")
    __hash__ = None  # type: ignore[assignment]
    ciphersuite: Ciphersuite
    _public_key: PublicKey
    _secret: bytearray

    def __init__(self, secret_key: bytes | bytearray, *, ciphersuite: Ciphersuite) -> None:
        """Wrap a 32-byte secret key.

        Raises InvalidInputError unless the bytes encode an integer from 1 to
        r - 1. The key is copied, so a bytearray passed in can be wiped
        afterwards.
        """
        check_ciphersuite(ciphersuite)
        check_secret("secret_key", secret_key)
        size = _limits.SECRET_KEY_SIZE
        check_size("secret_key", secret_key, minimum=size, maximum=size)
        secret = bytearray(secret_key)
        try:
            public_key = PublicKey(_keys.sk_to_pk(secret), ciphersuite=ciphersuite)
        except BaseException:
            secret[:] = bytes(len(secret))
            raise
        object.__setattr__(self, "_secret", secret)
        object.__setattr__(self, "ciphersuite", ciphersuite)
        object.__setattr__(self, "_public_key", public_key)

    @classmethod
    def generate(cls, *, ciphersuite: Ciphersuite) -> SecretKey:
        """Create a new secret key from 32 random bytes of the operating system.

        Raises RandomnessError if the operating system cannot provide them.
        """
        check_ciphersuite(ciphersuite)
        return cls(_keys.generate_secret_key(ciphersuite=ciphersuite), ciphersuite=ciphersuite)

    @classmethod
    def from_key_material(
        cls,
        key_material: bytes | bytearray,
        *,
        key_info: bytes = b"",
        key_dst: bytes | None = None,
        ciphersuite: Ciphersuite,
    ) -> SecretKey:
        """Derive a secret key with KeyGen. The arguments are those of pybbs.keygen."""
        check_ciphersuite(ciphersuite)
        check_secret("key_material", key_material)
        check_bytes("key_info", key_info)
        if key_dst is not None:
            check_bytes("key_dst", key_dst)
        secret_key = _keys.keygen(
            key_material, key_info=key_info, key_dst=key_dst, ciphersuite=ciphersuite
        )
        return cls(secret_key, ciphersuite=ciphersuite)

    def public_key(self) -> PublicKey:
        """Return the public key, with the same ciphersuite."""
        return self._public_key

    def to_bytes(self) -> bytes:
        """Return the 32-byte encoding of the key. The result cannot be wiped."""
        return bytes(self._secret)

    def sign(self, messages: Sequence[bytes], *, header: bytes = b"") -> bytes:
        """Sign the messages and the header. See pybbs.sign."""
        items = check_messages("messages", messages)
        check_bytes("header", header)
        return _signatures.sign(
            self._secret,
            self._public_key.to_bytes(),
            items,
            header=header,
            ciphersuite=self.ciphersuite,
        )

    def __eq__(self, other: object) -> bool:
        """Compare in constant time with respect to the keys."""
        if not isinstance(other, SecretKey):
            return NotImplemented
        same_key = hmac.compare_digest(self._secret, other._secret)
        return same_key and self.ciphersuite is other.ciphersuite

    def __repr__(self) -> str:
        """Name the ciphersuite and leave the key out."""
        return f"SecretKey(<redacted>, ciphersuite=Ciphersuite.{self.ciphersuite.name})"

    def __reduce__(self) -> NoReturn:
        """Refuse pickling, which would copy the key into a byte stream."""
        msg = "a SecretKey cannot be pickled; keep the result of to_bytes() in a secret store"
        raise TypeError(msg)

    def __del__(self) -> None:
        """Zero the copy of the key this object holds."""
        # The attribute is missing when __init__ raised before setting it.
        secret = getattr(self, "_secret", None)
        if secret is not None:
            secret[:] = bytes(len(secret))


class PublicKey(_Frozen):
    """A BBS public key and the ciphersuite it is used with.

    The key is checked when the object is made. PublicKey is immutable,
    hashable and comparable, and it can be pickled.
    """

    __slots__ = ("_octets", "ciphersuite")
    ciphersuite: Ciphersuite
    _octets: bytes

    def __init__(self, public_key: bytes, *, ciphersuite: Ciphersuite) -> None:
        """Wrap a 96-byte public key.

        Raises InvalidInputError unless the bytes are the canonical encoding
        of a point of G2 other than the identity.
        """
        check_ciphersuite(ciphersuite)
        # A plain bytes copy is what gets checked and stored, even when the
        # argument is a subclass of bytes.
        octets = bytes(check_bytes("public_key", public_key))
        size = _limits.PUBLIC_KEY_SIZE
        check_size("public_key", octets, minimum=size, maximum=size)
        _native.check_public_key(octets)
        object.__setattr__(self, "_octets", octets)
        object.__setattr__(self, "ciphersuite", ciphersuite)

    def to_bytes(self) -> bytes:
        """Return the 96-byte encoding of the key."""
        return self._octets

    def verify(self, signature: bytes, messages: Sequence[bytes], *, header: bytes = b"") -> bool:
        """Check a signature. See pybbs.verify."""
        check_bytes("signature", signature)
        items = check_messages("messages", messages)
        check_bytes("header", header)
        return _signatures.verify(
            self._octets, signature, items, header=header, ciphersuite=self.ciphersuite
        )

    def proof_gen(
        self,
        signature: bytes,
        messages: Sequence[bytes],
        disclosed_indexes: Sequence[int],
        *,
        header: bytes = b"",
        presentation_header: bytes = b"",
    ) -> bytes:
        """Make a proof of a signature under this key. See pybbs.proof_gen."""
        check_bytes("signature", signature)
        items = check_messages("messages", messages)
        indexes = check_indexes("disclosed_indexes", disclosed_indexes)
        check_bytes("header", header)
        check_bytes("presentation_header", presentation_header)
        return _proofs.proof_gen(
            self._octets,
            signature,
            items,
            indexes,
            header=header,
            presentation_header=presentation_header,
            ciphersuite=self.ciphersuite,
        )

    def proof_verify(
        self,
        proof: bytes,
        disclosed_messages: Sequence[bytes],
        disclosed_indexes: Sequence[int],
        *,
        header: bytes = b"",
        presentation_header: bytes = b"",
    ) -> bool:
        """Check a proof made with this key. See pybbs.proof_verify."""
        check_bytes("proof", proof)
        items = check_messages("disclosed_messages", disclosed_messages)
        indexes = check_indexes("disclosed_indexes", disclosed_indexes)
        check_bytes("header", header)
        check_bytes("presentation_header", presentation_header)
        return _proofs.proof_verify(
            self._octets,
            proof,
            items,
            indexes,
            header=header,
            presentation_header=presentation_header,
            ciphersuite=self.ciphersuite,
        )

    def __eq__(self, other: object) -> bool:
        """Compare the encodings and the ciphersuites."""
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self._octets == other._octets and self.ciphersuite is other.ciphersuite

    def __hash__(self) -> int:
        """Hash the encoding and the ciphersuite."""
        return hash((self._octets, self.ciphersuite))

    def __repr__(self) -> str:
        """Return an expression that makes an equal key."""
        return (
            f"PublicKey(bytes.fromhex({self._octets.hex()!r}), "
            f"ciphersuite=Ciphersuite.{self.ciphersuite.name})"
        )

    def __reduce__(self) -> tuple[functools.partial[PublicKey], tuple[bytes]]:
        """Pickle as a call to the constructor, which checks the key again."""
        return functools.partial(PublicKey, ciphersuite=self.ciphersuite), (self._octets,)
