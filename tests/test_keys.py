"""KeyGen, SkToPk and generate_secret_key."""

from __future__ import annotations

from typing import TYPE_CHECKING

import curve
import pytest
import vector_files
from hypothesis import given, settings
from hypothesis import strategies as st

import pybbs
from pybbs import Ciphersuite

if TYPE_CHECKING:
    from collections.abc import Iterator

    from libbbs_oracle import Oracle
    from native_hooks import Hooks

SHA = Ciphersuite.BLS12_381_SHA_256
SHAKE = Ciphersuite.BLS12_381_SHAKE_256
KEY_MATERIAL = bytes(range(32))


def test_keypair_fixture(suite_directory: str, suite: Ciphersuite) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, "keypair.json")
    secret_key = pybbs.keygen(
        bytes.fromhex(fixture["keyMaterial"]),
        key_info=bytes.fromhex(fixture["keyInfo"]),
        key_dst=bytes.fromhex(fixture["keyDst"]),
        ciphersuite=suite,
    )
    assert secret_key.hex() == fixture["keyPair"]["secretKey"]
    assert pybbs.sk_to_pk(secret_key).hex() == fixture["keyPair"]["publicKey"]


def test_the_fixture_key_dst_is_not_the_default(suite_directory: str, suite: Ciphersuite) -> None:
    # The fixture uses api_id || "KEYGEN_DST_". The default of KeyGen in the
    # draft is ciphersuite_id || "KEYGEN_DST_".
    fixture = vector_files.bbs_fixture(suite_directory, "keypair.json")
    material = bytes.fromhex(fixture["keyMaterial"])
    info = bytes.fromhex(fixture["keyInfo"])
    default = suite.value.encode("ascii") + b"KEYGEN_DST_"
    assert bytes.fromhex(fixture["keyDst"]) == suite.value.encode("ascii") + b"H2G_HM2S_KEYGEN_DST_"

    with_default = pybbs.keygen(material, key_info=info, ciphersuite=suite)
    assert with_default == pybbs.keygen(material, key_info=info, key_dst=default, ciphersuite=suite)
    assert with_default.hex() != fixture["keyPair"]["secretKey"]


@pytest.mark.hooks
def test_default_key_dst(hooks: Hooks, suite_number: int, suite: Ciphersuite) -> None:
    assert hooks.default_key_dst(suite_number) == suite.value.encode("ascii") + b"KEYGEN_DST_"


def test_keygen_is_deterministic_and_separates_its_inputs(suite: Ciphersuite) -> None:
    key = pybbs.keygen(KEY_MATERIAL, ciphersuite=suite)
    assert len(key) == 32
    assert key == pybbs.keygen(KEY_MATERIAL, ciphersuite=suite)
    assert key == pybbs.keygen(bytearray(KEY_MATERIAL), key_info=b"", ciphersuite=suite)
    others = {
        pybbs.keygen(KEY_MATERIAL[::-1], ciphersuite=suite),
        pybbs.keygen(KEY_MATERIAL, key_info=b"a", ciphersuite=suite),
        pybbs.keygen(KEY_MATERIAL, key_dst=b"another tag", ciphersuite=suite),
        pybbs.keygen(KEY_MATERIAL + b"\x00", ciphersuite=suite),
    }
    assert len(others) == 4
    assert key not in others


def test_the_ciphersuites_derive_different_keys() -> None:
    assert pybbs.keygen(KEY_MATERIAL, ciphersuite=SHA) != pybbs.keygen(
        KEY_MATERIAL, ciphersuite=SHAKE
    )
    # Even with the same tag, the two suites hash differently.
    assert pybbs.keygen(KEY_MATERIAL, key_dst=b"tag", ciphersuite=SHA) != pybbs.keygen(
        KEY_MATERIAL, key_dst=b"tag", ciphersuite=SHAKE
    )


def test_key_info_length_is_part_of_the_input(suite: Ciphersuite) -> None:
    # derive_input = key_material || I2OSP(len(key_info), 2) || key_info, so
    # moving octets between the two inputs changes the key.
    moved = pybbs.keygen(KEY_MATERIAL + b"\x00\x01", key_info=b"x", ciphersuite=suite)
    assert moved != pybbs.keygen(KEY_MATERIAL, key_info=b"\x00\x01x", ciphersuite=suite)


@pytest.mark.parametrize("size", [0, 1, 16, 31])
def test_short_key_material_is_refused(suite: Ciphersuite, size: int) -> None:
    with pytest.raises(pybbs.InvalidInputError, match="key_material must be 32 to 65535"):
        pybbs.keygen(bytes(size), ciphersuite=suite)


def test_key_material_size_limits(suite: Ciphersuite) -> None:
    assert len(pybbs.keygen(bytes(32), ciphersuite=suite)) == 32
    assert len(pybbs.keygen(bytes(65_535), ciphersuite=suite)) == 32
    with pytest.raises(pybbs.InvalidInputError):
        pybbs.keygen(bytes(65_536), ciphersuite=suite)


def test_key_info_size_limit(suite: Ciphersuite) -> None:
    assert len(pybbs.keygen(KEY_MATERIAL, key_info=bytes(65_535), ciphersuite=suite)) == 32
    with pytest.raises(pybbs.InvalidInputError, match="key_info must be 0 to 65535"):
        pybbs.keygen(KEY_MATERIAL, key_info=bytes(65_536), ciphersuite=suite)


def test_key_dst_size_limits(suite: Ciphersuite) -> None:
    assert len(pybbs.keygen(KEY_MATERIAL, key_dst=bytes(1), ciphersuite=suite)) == 32
    assert len(pybbs.keygen(KEY_MATERIAL, key_dst=bytes(255), ciphersuite=suite)) == 32
    for size in (0, 256):
        with pytest.raises(pybbs.InvalidInputError, match="key_dst must be 1 to 255"):
            pybbs.keygen(KEY_MATERIAL, key_dst=bytes(size), ciphersuite=suite)


@pytest.mark.parametrize("value", ["a" * 32, 32, None, memoryview(KEY_MATERIAL), [0] * 32])
def test_keygen_refuses_other_types_of_key_material(value: object) -> None:
    with pytest.raises(TypeError, match="key_material must be bytes or bytearray"):
        pybbs.keygen(value, ciphersuite=SHA)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["info", bytearray(b"info"), 1, None])
def test_keygen_refuses_other_types_of_key_info(value: object) -> None:
    with pytest.raises(TypeError, match="key_info must be bytes"):
        pybbs.keygen(KEY_MATERIAL, key_info=value, ciphersuite=SHA)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["tag", bytearray(b"tag"), 1])
def test_keygen_refuses_other_types_of_key_dst(value: object) -> None:
    with pytest.raises(TypeError, match="key_dst must be bytes"):
        pybbs.keygen(KEY_MATERIAL, key_dst=value, ciphersuite=SHA)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["BLS12_381_SHA_256", 0, None, SHA.value])
def test_the_ciphersuite_has_to_be_the_enum(value: object) -> None:
    with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
        pybbs.keygen(KEY_MATERIAL, ciphersuite=value)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
        pybbs.generate_secret_key(ciphersuite=value)  # type: ignore[arg-type]


def test_the_ciphersuite_is_a_required_keyword() -> None:
    with pytest.raises(TypeError):
        pybbs.keygen(KEY_MATERIAL)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pybbs.keygen(KEY_MATERIAL, b"", None, SHA)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pybbs.generate_secret_key()  # type: ignore[call-arg]


def test_generate_secret_key(suite: Ciphersuite) -> None:
    keys = {pybbs.generate_secret_key(ciphersuite=suite) for _ in range(20)}
    assert len(keys) == 20
    for key in keys:
        assert len(key) == 32
        assert 0 < int.from_bytes(key, "big") < curve.GROUP_ORDER
        assert len(pybbs.sk_to_pk(key)) == 96


@pytest.fixture
def failing_random(hooks: Hooks) -> Iterator[None]:
    hooks.set_random_failure(True)
    try:
        yield
    finally:
        hooks.set_random_failure(False)


@pytest.mark.hooks
@pytest.mark.usefixtures("failing_random")
def test_generate_secret_key_raises_when_the_random_source_fails(suite: Ciphersuite) -> None:
    with pytest.raises(pybbs.RandomnessError):
        pybbs.generate_secret_key(ciphersuite=suite)
    # Deterministic operations do not use the random source.
    assert len(pybbs.keygen(KEY_MATERIAL, ciphersuite=suite)) == 32


def scalar_bytes(value: int) -> bytes:
    return value.to_bytes(32, "big")


@pytest.mark.parametrize("value", [0, curve.GROUP_ORDER, curve.GROUP_ORDER + 1, 2**255, 2**256 - 1])
def test_sk_to_pk_refuses_scalars_outside_the_range(value: int) -> None:
    with pytest.raises(pybbs.InvalidInputError):
        pybbs.sk_to_pk(scalar_bytes(value))


def test_sk_to_pk_accepts_the_ends_of_the_range() -> None:
    lowest = pybbs.sk_to_pk(scalar_bytes(1))
    highest = pybbs.sk_to_pk(scalar_bytes(curve.GROUP_ORDER - 1))
    assert len(lowest) == len(highest) == 96
    # (r - 1) * BP2 = -BP2: the same x, the other y.
    assert lowest[1:] == highest[1:]
    assert lowest[0] ^ highest[0] == curve.SIGN_FLAG


@pytest.mark.parametrize("size", [0, 31, 33, 64])
def test_sk_to_pk_refuses_other_lengths(size: int) -> None:
    with pytest.raises(pybbs.InvalidInputError, match="secret_key must be 32 bytes long"):
        pybbs.sk_to_pk(bytes([1]) * size)


@pytest.mark.parametrize("value", ["0" * 32, 1, None, memoryview(bytes(32))])
def test_sk_to_pk_refuses_other_types(value: object) -> None:
    with pytest.raises(TypeError, match="secret_key must be bytes or bytearray"):
        pybbs.sk_to_pk(value)  # type: ignore[arg-type]


def test_a_bytearray_secret_is_read_and_left_alone(suite: Ciphersuite) -> None:
    key = pybbs.keygen(KEY_MATERIAL, ciphersuite=suite)
    mutable = bytearray(key)
    assert pybbs.sk_to_pk(mutable) == pybbs.sk_to_pk(key)
    assert mutable == key
    # The caller can now wipe their copy.
    mutable[:] = bytes(len(mutable))


def test_error_messages_do_not_contain_key_material() -> None:
    secret = b"\xa5" * 31
    with pytest.raises(pybbs.InvalidInputError) as caught:
        pybbs.keygen(secret, ciphersuite=SHA)
    assert "a5" not in str(caught.value).lower()
    assert secret not in str(caught.value).encode()


@pytest.mark.oracle
@settings(max_examples=150, deadline=None)
@given(
    key_material=st.binary(min_size=32, max_size=200),
    key_info=st.binary(max_size=200),
    key_dst=st.one_of(st.none(), st.binary(min_size=1, max_size=255)),
)
def test_keys_match_libbbs(
    suite: Ciphersuite,
    oracle: Oracle,
    key_material: bytes,
    key_info: bytes,
    key_dst: bytes | None,
) -> None:
    secret_key = pybbs.keygen(key_material, key_info=key_info, key_dst=key_dst, ciphersuite=suite)
    assert secret_key == oracle.keygen(key_material, key_info, key_dst)
    assert pybbs.sk_to_pk(secret_key) == oracle.sk_to_pk(secret_key)


@pytest.mark.oracle
def test_largest_keygen_inputs_match_libbbs(suite: Ciphersuite, oracle: Oracle) -> None:
    key_material = bytes(range(256)) * 255 + bytes(255)
    key_info = bytes(reversed(range(256))) * 255 + bytes(255)
    assert len(key_material) == len(key_info) == 65_535
    secret_key = pybbs.keygen(key_material, key_info=key_info, ciphersuite=suite)
    assert secret_key == oracle.keygen(key_material, key_info)
