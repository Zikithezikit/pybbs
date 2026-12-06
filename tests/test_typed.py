"""SecretKey and PublicKey."""

from __future__ import annotations

import copy
import gc
import hmac
import pickle

import pytest
from adversarial import BAD_SCALARS, bad_g2_points, scalar

import pybbs
from pybbs import Ciphersuite, PublicKey, SecretKey

SHA = Ciphersuite.BLS12_381_SHA_256
SHAKE = Ciphersuite.BLS12_381_SHAKE_256
MESSAGES = [b"first", b"", b"third"]
KEY_MATERIAL = bytes(range(32))


def test_the_typed_layer_round_trips(suite: Ciphersuite) -> None:
    secret_key = SecretKey.generate(ciphersuite=suite)
    public_key = secret_key.public_key()
    assert secret_key.ciphersuite is suite
    assert public_key.ciphersuite is suite
    signature = secret_key.sign(MESSAGES, header=b"header")
    assert public_key.verify(signature, MESSAGES, header=b"header")
    assert not public_key.verify(signature, MESSAGES)
    proof = public_key.proof_gen(
        signature, MESSAGES, [0, 2], header=b"header", presentation_header=b"nonce"
    )
    assert public_key.proof_verify(
        proof,
        [MESSAGES[0], MESSAGES[2]],
        [0, 2],
        header=b"header",
        presentation_header=b"nonce",
    )
    assert not public_key.proof_verify(proof, [MESSAGES[0], MESSAGES[2]], [0, 2])


def test_the_typed_layer_matches_the_bytes_layer(suite: Ciphersuite) -> None:
    secret_key = SecretKey.from_key_material(KEY_MATERIAL, key_info=b"info", ciphersuite=suite)
    expected = pybbs.keygen(KEY_MATERIAL, key_info=b"info", ciphersuite=suite)
    assert secret_key.to_bytes() == expected
    assert secret_key.public_key().to_bytes() == pybbs.sk_to_pk(expected)
    signature = secret_key.sign(MESSAGES)
    assert signature == pybbs.sign(expected, pybbs.sk_to_pk(expected), MESSAGES, ciphersuite=suite)
    custom = SecretKey.from_key_material(KEY_MATERIAL, key_dst=b"my dst", ciphersuite=suite)
    assert custom.to_bytes() == pybbs.keygen(KEY_MATERIAL, key_dst=b"my dst", ciphersuite=suite)


def test_keys_carry_their_ciphersuite() -> None:
    secret_key = SecretKey.from_key_material(KEY_MATERIAL, ciphersuite=SHA)
    signature = secret_key.sign(MESSAGES)
    other_suite = PublicKey(secret_key.public_key().to_bytes(), ciphersuite=SHAKE)
    assert secret_key.public_key().verify(signature, MESSAGES)
    assert not other_suite.verify(signature, MESSAGES)
    assert other_suite != secret_key.public_key()
    same_bytes = SecretKey(secret_key.to_bytes(), ciphersuite=SHAKE)
    assert same_bytes != secret_key


def test_secret_key_equality(suite: Ciphersuite) -> None:
    first = SecretKey.from_key_material(KEY_MATERIAL, ciphersuite=suite)
    again = SecretKey(first.to_bytes(), ciphersuite=suite)
    other = SecretKey.from_key_material(KEY_MATERIAL, key_info=b"x", ciphersuite=suite)
    assert first == again
    assert first != other
    assert first != first.to_bytes()
    assert first.__eq__(first.to_bytes()) is NotImplemented


def test_secret_key_equality_uses_a_constant_time_compare(
    suite: Ciphersuite, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[object, object]] = []
    original = hmac.compare_digest

    def compare_digest(first: bytearray, second: bytearray) -> bool:
        calls.append((first, second))
        return original(first, second)

    monkeypatch.setattr("pybbs._typed.hmac.compare_digest", compare_digest)
    key = SecretKey(scalar(5), ciphersuite=suite)
    assert key == SecretKey(scalar(5), ciphersuite=suite)
    assert len(calls) == 1


def test_secret_key_repr_and_str_hide_the_key(suite: Ciphersuite) -> None:
    key = SecretKey.from_key_material(KEY_MATERIAL, ciphersuite=suite)
    text = f"{key!r} {key!s} {key}"
    assert key.to_bytes().hex() not in text
    assert str(key.to_bytes()) not in text
    assert repr(key) == f"SecretKey(<redacted>, ciphersuite=Ciphersuite.{suite.name})"


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_secret_key_cannot_be_pickled(protocol: int) -> None:
    key = SecretKey(scalar(5), ciphersuite=SHA)
    with pytest.raises(TypeError, match="cannot be pickled"):
        pickle.dumps(key, protocol=protocol)


def test_keys_are_immutable() -> None:
    secret_key = SecretKey(scalar(5), ciphersuite=SHA)
    public_key = secret_key.public_key()
    for key in (secret_key, public_key):
        with pytest.raises(AttributeError, match="immutable"):
            key.ciphersuite = SHAKE
        with pytest.raises(AttributeError, match="immutable"):
            key.extra = 1
        with pytest.raises(AttributeError, match="immutable"):
            del key.ciphersuite
        assert copy.copy(key) is key
        assert copy.deepcopy([key])[0] is key


def test_secret_key_is_not_hashable() -> None:
    key = SecretKey(scalar(5), ciphersuite=SHA)
    with pytest.raises(TypeError, match="unhashable"):
        hash(key)
    with pytest.raises(TypeError, match="unhashable"):
        {key}  # noqa: B018


def test_secret_key_copies_its_input_and_zeroes_its_copy_when_freed() -> None:
    material = bytearray(scalar(5))
    key = SecretKey(material, ciphersuite=SHA)
    material[:] = bytes(len(material))
    assert key.to_bytes() == scalar(5)
    held = key._secret  # noqa: SLF001
    del key
    gc.collect()
    assert held == bytes(len(held))


def test_a_refused_secret_key_leaves_nothing_behind() -> None:
    # The copy made before the check is zeroed, and the half-made object
    # can be freed.
    with pytest.raises(pybbs.InvalidInputError):
        SecretKey(bytes(32), ciphersuite=SHA)
    with pytest.raises(TypeError):
        SecretKey(scalar(5), ciphersuite="SHA")  # type: ignore[arg-type]
    gc.collect()


@pytest.mark.parametrize("value", BAD_SCALARS)
def test_secret_key_refuses_scalars_outside_the_range(value: int) -> None:
    with pytest.raises(pybbs.InvalidInputError):
        SecretKey(scalar(value), ciphersuite=SHA)


@pytest.mark.parametrize("size", [0, 31, 33])
def test_secret_key_refuses_other_lengths(size: int) -> None:
    with pytest.raises(pybbs.InvalidInputError, match="secret_key must be 32 bytes"):
        SecretKey(bytes([1]) * size, ciphersuite=SHA)


@pytest.mark.parametrize("value", ["00" * 32, None, memoryview(bytes(32)), 5])
def test_secret_key_refuses_other_types(value: object) -> None:
    with pytest.raises(TypeError, match="secret_key must be bytes or bytearray"):
        SecretKey(value, ciphersuite=SHA)  # type: ignore[arg-type]


def test_the_ciphersuite_is_a_required_enum_keyword() -> None:
    key = scalar(5)
    public_key = pybbs.sk_to_pk(key)
    with pytest.raises(TypeError):
        SecretKey(key)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        SecretKey(key, SHA)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        PublicKey(public_key)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        SecretKey.generate()  # type: ignore[call-arg]
    for value in ("SHA", 0, None):
        with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
            SecretKey(key, ciphersuite=value)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
            PublicKey(public_key, ciphersuite=value)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
            SecretKey.generate(ciphersuite=value)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
            SecretKey.from_key_material(KEY_MATERIAL, ciphersuite=value)  # type: ignore[arg-type]


def test_public_key_equality_and_hash(suite: Ciphersuite) -> None:
    first = SecretKey(scalar(5), ciphersuite=suite).public_key()
    again = PublicKey(first.to_bytes(), ciphersuite=suite)
    other = SecretKey(scalar(6), ciphersuite=suite).public_key()
    assert first == again
    assert hash(first) == hash(again)
    assert first != other
    assert len({first, again, other}) == 2
    assert first != first.to_bytes()
    assert first.__eq__(first.to_bytes()) is NotImplemented


def test_public_key_repr_is_an_expression_for_the_key(suite: Ciphersuite) -> None:
    key = SecretKey(scalar(5), ciphersuite=suite).public_key()
    rebuilt = eval(repr(key), {"PublicKey": PublicKey, "Ciphersuite": Ciphersuite})  # noqa: S307
    assert rebuilt == key


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_public_key_pickles(protocol: int) -> None:
    key = SecretKey(scalar(5), ciphersuite=SHAKE).public_key()
    restored = pickle.loads(pickle.dumps(key, protocol=protocol))  # noqa: S301
    assert restored == key
    assert restored.ciphersuite is SHAKE


@pytest.mark.parametrize("name", sorted(bad_g2_points()))
def test_public_key_refuses_a_bad_point(name: str) -> None:
    with pytest.raises(pybbs.InvalidInputError):
        PublicKey(bad_g2_points()[name], ciphersuite=SHA)


@pytest.mark.parametrize("size", [0, 95, 97])
def test_public_key_refuses_other_lengths(size: int) -> None:
    key = pybbs.sk_to_pk(scalar(5))
    with pytest.raises(pybbs.InvalidInputError, match="public_key must be 96 bytes"):
        PublicKey((key * 2)[:size], ciphersuite=SHA)


@pytest.mark.parametrize("value", [bytearray(96), "00" * 96, None, memoryview(bytes(96))])
def test_public_key_refuses_other_types(value: object) -> None:
    with pytest.raises(TypeError, match="public_key must be bytes"):
        PublicKey(value, ciphersuite=SHA)  # type: ignore[arg-type]


class _OtherBytes(bytes):
    """A bytes subclass whose bytes() conversion gives other octets."""

    __slots__ = ()

    def __bytes__(self) -> bytes:
        return bytes(96)


def test_public_key_checks_the_octets_it_keeps() -> None:
    key = pybbs.sk_to_pk(scalar(5))
    with pytest.raises(pybbs.InvalidInputError):
        PublicKey(_OtherBytes(key), ciphersuite=SHA)
    assert type(PublicKey(key, ciphersuite=SHA).to_bytes()) is bytes


def test_the_native_public_key_check() -> None:
    from pybbs import _native  # noqa: PLC0415

    _native.check_public_key(pybbs.sk_to_pk(scalar(5)))
    for key in [*bad_g2_points().values(), b"", bytes(97)]:
        with pytest.raises(pybbs.InvalidInputError):
            _native.check_public_key(key)
