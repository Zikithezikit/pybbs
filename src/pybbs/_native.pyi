"""Native core of pybbs. Use the functions of the pybbs package instead."""

from collections.abc import Sequence


def self_test() -> None:
    """Run the known-answer self-tests. Raises SelfTestError if one fails."""

def keygen(suite: int, key_material: bytes | bytearray, key_info: bytes, key_dst: bytes | None, /) -> bytes:
    """KeyGen of the draft. Returns the 32-octet secret key."""

def generate_secret_key(suite: int, /) -> bytes:
    """KeyGen on 32 fresh octets from the operating system."""

def sk_to_pk(secret_key: bytes | bytearray, /) -> bytes:
    """SkToPk of the draft. Returns the 96-octet public key."""

def sign(suite: int, secret_key: bytes | bytearray, public_key: bytes, header: bytes, messages: Sequence[bytes], /) -> bytes:
    """Sign of the draft. Raises for every input it does not accept."""

def verify(suite: int, public_key: bytes, signature: bytes, header: bytes, messages: Sequence[bytes], /) -> bool:
    """Verify of the draft. Returns False for every input it does not accept."""
