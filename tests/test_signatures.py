"""Sign and Verify."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import vector_files
from adversarial import (
    BAD_SCALARS,
    POINT_SIZE,
    bad_g1_points,
    bad_g2_points,
    scalar,
)
from hypothesis import given, settings
from hypothesis import strategies as st

import pybbs
from pybbs import Ciphersuite, _limits, _native

if TYPE_CHECKING:
    from libbbs_oracle import Oracle
    from native_hooks import Hooks

SHA = Ciphersuite.BLS12_381_SHA_256
SHAKE = Ciphersuite.BLS12_381_SHAKE_256
SIGNATURE_FIXTURES = vector_files.bbs_fixture_names("signature")
VALID_FIXTURES = [
    "signature/signature001.json",
    "signature/signature004.json",
    "signature/signature010.json",
]
MESSAGES = [b"", b"first message", bytes(range(256))]
HEADER = b"header"


class Case:
    """The inputs and the expected outcome of one signature fixture."""

    def __init__(self, suite_directory: str, name: str) -> None:
        """Read the fixture file."""
        fixture = vector_files.bbs_fixture(suite_directory, name)
        self.secret_key = bytes.fromhex(fixture["signerKeyPair"]["secretKey"])
        self.public_key = bytes.fromhex(fixture["signerKeyPair"]["publicKey"])
        self.header = bytes.fromhex(fixture["header"])
        self.messages = [bytes.fromhex(message) for message in fixture["messages"]]
        self.signature = bytes.fromhex(fixture["signature"])
        self.valid: bool = fixture["result"]["valid"]
        self.trace: dict[str, str] = fixture["trace"]


def key_pair(suite: Ciphersuite, seed: int = 0) -> tuple[bytes, bytes]:
    secret_key = pybbs.keygen(bytes([seed]) * 32, ciphersuite=suite)
    return secret_key, pybbs.sk_to_pk(secret_key)


def make_signature(suite: Ciphersuite) -> tuple[bytes, bytes]:
    secret_key, public_key = key_pair(suite)
    return public_key, pybbs.sign(
        secret_key, public_key, MESSAGES, header=HEADER, ciphersuite=suite
    )


@pytest.mark.parametrize("name", SIGNATURE_FIXTURES)
def test_signature_fixture(suite_directory: str, suite: Ciphersuite, name: str) -> None:
    case = Case(suite_directory, name)
    assert (
        pybbs.verify(
            case.public_key, case.signature, case.messages, header=case.header, ciphersuite=suite
        )
        is case.valid
    )
    if case.valid:
        signature = pybbs.sign(
            case.secret_key, case.public_key, case.messages, header=case.header, ciphersuite=suite
        )
        assert signature == case.signature


def test_the_wrong_public_key_fixture_is_refused_by_sign(
    suite_directory: str, suite: Ciphersuite
) -> None:
    case = Case(suite_directory, "signature/signature007.json")
    assert not case.valid
    with pytest.raises(pybbs.KeyMismatchError):
        pybbs.sign(
            case.secret_key, case.public_key, case.messages, header=case.header, ciphersuite=suite
        )


@pytest.mark.hooks
@pytest.mark.parametrize("name", VALID_FIXTURES)
def test_signature_trace(hooks: Hooks, suite_directory: str, suite_number: int, name: str) -> None:
    case = Case(suite_directory, name)
    domain, b = hooks.signature_trace(suite_number, case.public_key, case.header, case.messages)
    assert domain.hex() == case.trace["domain"]
    assert b.hex() == case.trace["B"]


@pytest.mark.parametrize("name", VALID_FIXTURES)
def test_every_bit_flip_of_a_fixture_signature_fails(
    suite_directory: str, suite: Ciphersuite, name: str
) -> None:
    case = Case(suite_directory, name)
    for bit in range(len(case.signature) * 8):
        flipped = bytearray(case.signature)
        flipped[bit // 8] ^= 0x80 >> (bit % 8)
        assert not pybbs.verify(
            case.public_key, bytes(flipped), case.messages, header=case.header, ciphersuite=suite
        ), bit


def test_sign_is_deterministic_and_the_signature_verifies(suite: Ciphersuite) -> None:
    public_key, signature = make_signature(suite)
    assert len(signature) == 80
    assert make_signature(suite) == (public_key, signature)
    assert pybbs.verify(public_key, signature, MESSAGES, header=HEADER, ciphersuite=suite)
    assert pybbs.verify(public_key, signature, tuple(MESSAGES), header=HEADER, ciphersuite=suite)


def test_no_messages_and_no_header(suite: Ciphersuite) -> None:
    secret_key, public_key = key_pair(suite)
    signature = pybbs.sign(secret_key, public_key, [], ciphersuite=suite)
    assert pybbs.verify(public_key, signature, [], ciphersuite=suite)
    assert pybbs.verify(public_key, signature, [], header=b"", ciphersuite=suite)
    assert not pybbs.verify(public_key, signature, [b""], ciphersuite=suite)
    assert not pybbs.verify(public_key, signature, [], header=b"\x00", ciphersuite=suite)


def test_a_bytearray_secret_key_signs_the_same(suite: Ciphersuite) -> None:
    secret_key, public_key = key_pair(suite)
    mutable = bytearray(secret_key)
    assert pybbs.sign(mutable, public_key, MESSAGES, ciphersuite=suite) == pybbs.sign(
        secret_key, public_key, MESSAGES, ciphersuite=suite
    )
    assert mutable == secret_key


def test_any_change_makes_verify_fail(suite: Ciphersuite) -> None:
    public_key, signature = make_signature(suite)
    _, other_key = key_pair(suite, seed=1)
    changes = [
        (other_key, MESSAGES, HEADER),
        (public_key, MESSAGES, b"Header"),
        (public_key, MESSAGES, b""),
        (public_key, MESSAGES[:-1], HEADER),
        (public_key, [*MESSAGES, b""], HEADER),
        (public_key, MESSAGES[::-1], HEADER),
        (public_key, [b"\x00", *MESSAGES[1:]], HEADER),
    ]
    for key, messages, header in changes:
        assert not pybbs.verify(key, signature, messages, header=header, ciphersuite=suite)


def test_the_ciphersuites_do_not_verify_each_other() -> None:
    for suite, other in ((SHA, SHAKE), (SHAKE, SHA)):
        public_key, signature = make_signature(suite)
        assert not pybbs.verify(public_key, signature, MESSAGES, header=HEADER, ciphersuite=other)


def test_sign_refuses_a_public_key_of_another_secret_key(suite: Ciphersuite) -> None:
    secret_key, _ = key_pair(suite)
    _, other_key = key_pair(suite, seed=1)
    with pytest.raises(pybbs.KeyMismatchError, match="does not belong"):
        pybbs.sign(secret_key, other_key, MESSAGES, ciphersuite=suite)
    # A KeyMismatchError is also an InvalidInputError.
    with pytest.raises(pybbs.InvalidInputError):
        pybbs.sign(secret_key, other_key, MESSAGES, ciphersuite=suite)


@pytest.mark.parametrize("name", sorted(bad_g2_points()))
def test_sign_refuses_a_bad_public_key(suite: Ciphersuite, name: str) -> None:
    secret_key, _ = key_pair(suite)
    with pytest.raises(pybbs.KeyMismatchError):
        pybbs.sign(secret_key, bad_g2_points()[name], MESSAGES, ciphersuite=suite)


@pytest.mark.parametrize("value", BAD_SCALARS)
def test_sign_refuses_a_secret_key_outside_the_range(suite: Ciphersuite, value: int) -> None:
    _, public_key = key_pair(suite)
    with pytest.raises(pybbs.InvalidInputError, match="scalar"):
        pybbs.sign(scalar(value), public_key, MESSAGES, ciphersuite=suite)


@pytest.mark.parametrize(("secret_size", "public_size"), [(31, 96), (33, 96), (32, 95), (32, 97)])
def test_sign_refuses_keys_of_other_lengths(
    suite: Ciphersuite, secret_size: int, public_size: int
) -> None:
    with pytest.raises(pybbs.InvalidInputError, match="must be"):
        pybbs.sign(bytes([1]) * secret_size, bytes(public_size), MESSAGES, ciphersuite=suite)


@pytest.mark.parametrize("name", sorted(bad_g2_points()))
def test_verify_returns_false_for_a_bad_public_key(suite: Ciphersuite, name: str) -> None:
    _, signature = make_signature(suite)
    assert not pybbs.verify(
        bad_g2_points()[name], signature, MESSAGES, header=HEADER, ciphersuite=suite
    )


@pytest.mark.parametrize("name", sorted(bad_g1_points()))
def test_verify_returns_false_for_a_bad_point_in_the_signature(
    suite: Ciphersuite, name: str
) -> None:
    public_key, signature = make_signature(suite)
    forged = bad_g1_points()[name] + signature[POINT_SIZE:]
    assert not pybbs.verify(public_key, forged, MESSAGES, header=HEADER, ciphersuite=suite)


@pytest.mark.parametrize("value", BAD_SCALARS)
def test_verify_returns_false_for_a_bad_scalar_in_the_signature(
    suite: Ciphersuite, value: int
) -> None:
    public_key, signature = make_signature(suite)
    forged = signature[:POINT_SIZE] + scalar(value)
    assert not pybbs.verify(public_key, forged, MESSAGES, header=HEADER, ciphersuite=suite)


@pytest.mark.parametrize("size", [0, 79, 81, 160])
def test_verify_returns_false_for_a_signature_of_another_length(
    suite: Ciphersuite, size: int
) -> None:
    public_key, signature = make_signature(suite)
    resized = (signature * 2)[:size]
    assert not pybbs.verify(public_key, resized, MESSAGES, header=HEADER, ciphersuite=suite)


@pytest.mark.parametrize("size", [0, 48, 95, 97, 192])
def test_verify_returns_false_for_a_public_key_of_another_length(
    suite: Ciphersuite, size: int
) -> None:
    public_key, signature = make_signature(suite)
    resized = (public_key * 2)[:size]
    assert not pybbs.verify(resized, signature, MESSAGES, header=HEADER, ciphersuite=suite)


def test_message_limits(suite: Ciphersuite) -> None:
    secret_key, public_key = key_pair(suite)
    _, signature = make_signature(suite)
    longest = bytes(_limits.MAX_MESSAGE_SIZE)
    too_many = [b""] * (_limits.MAX_MESSAGES + 1)
    too_long = [longest + b"\x00"]
    # Seventeen references to one 16 MiB object: 272 MiB in total.
    too_much = [longest] * (_limits.MAX_TOTAL_MESSAGE_SIZE // _limits.MAX_MESSAGE_SIZE + 1)
    for messages in (too_many, too_long, too_much):
        with pytest.raises(pybbs.InvalidInputError, match="messages must be at most"):
            pybbs.sign(secret_key, public_key, messages, ciphersuite=suite)
        assert not pybbs.verify(public_key, signature, messages, ciphersuite=suite)


def test_header_limit(suite: Ciphersuite) -> None:
    secret_key, public_key = key_pair(suite)
    _, signature = make_signature(suite)
    header = bytes(_limits.MAX_HEADER_SIZE + 1)
    with pytest.raises(pybbs.InvalidInputError, match="header must be 0 to"):
        pybbs.sign(secret_key, public_key, [], header=header, ciphersuite=suite)
    assert not pybbs.verify(public_key, signature, [], header=header, ciphersuite=suite)


def test_the_largest_header_is_accepted(suite: Ciphersuite) -> None:
    secret_key, public_key = key_pair(suite)
    header = bytes(_limits.MAX_HEADER_SIZE)
    signature = pybbs.sign(secret_key, public_key, [b"m"], header=header, ciphersuite=suite)
    assert pybbs.verify(public_key, signature, [b"m"], header=header, ciphersuite=suite)


def test_the_native_module_checks_the_limits_itself(suite: Ciphersuite) -> None:
    # The same checks again, one layer down, for a caller that skips the
    # package.
    secret_key, public_key = key_pair(suite)
    _, signature = make_signature(suite)
    number = list(Ciphersuite).index(suite)
    too_many = [b""] * (_limits.MAX_MESSAGES + 1)
    too_long = [bytes(_limits.MAX_MESSAGE_SIZE + 1)]
    header = bytes(_limits.MAX_HEADER_SIZE + 1)
    for messages, extra_header in ((too_many, b""), (too_long, b""), ([], header)):
        with pytest.raises(pybbs.InvalidInputError, match="larger than pybbs accepts"):
            _native.sign(number, secret_key, public_key, extra_header, messages)
        assert not _native.verify(number, public_key, signature, extra_header, messages)
    with pytest.raises(pybbs.InvalidInputError, match="wrong length"):
        _native.sign(number, secret_key, public_key[:95], b"", [])
    assert not _native.verify(number, public_key, signature[:79], b"", [])


@pytest.mark.parametrize(
    "messages",
    [
        "text",
        b"bytes",
        bytearray(b"x"),
        None,
        1,
        [b"ok", "text"],
        [bytearray(b"x")],
        (memoryview(b"x"),),
    ],
)
def test_messages_have_to_be_a_sequence_of_bytes(suite: Ciphersuite, messages: object) -> None:
    secret_key, public_key = key_pair(suite)
    _, signature = make_signature(suite)
    with pytest.raises(TypeError, match="must be"):
        pybbs.sign(secret_key, public_key, messages, ciphersuite=suite)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="must be"):
        pybbs.verify(public_key, signature, messages, ciphersuite=suite)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["text", bytearray(b"x" * 96), memoryview(bytes(96)), None])
def test_public_inputs_have_to_be_bytes(suite: Ciphersuite, value: object) -> None:
    secret_key, public_key = key_pair(suite)
    _, signature = make_signature(suite)
    with pytest.raises(TypeError, match="public_key must be bytes"):
        pybbs.sign(secret_key, value, [], ciphersuite=suite)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="header must be bytes"):
        pybbs.sign(secret_key, public_key, [], header=value, ciphersuite=suite)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="public_key must be bytes"):
        pybbs.verify(value, signature, [], ciphersuite=suite)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="signature must be bytes"):
        pybbs.verify(public_key, value, [], ciphersuite=suite)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="header must be bytes"):
        pybbs.verify(public_key, signature, [], header=value, ciphersuite=suite)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["0" * 32, None, memoryview(bytes(32))])
def test_sign_refuses_other_types_of_secret_key(suite: Ciphersuite, value: object) -> None:
    _, public_key = key_pair(suite)
    with pytest.raises(TypeError, match="secret_key must be bytes or bytearray"):
        pybbs.sign(value, public_key, [], ciphersuite=suite)  # type: ignore[arg-type]


def test_the_ciphersuite_is_a_required_enum_keyword() -> None:
    secret_key, public_key = key_pair(SHA)
    _, signature = make_signature(SHA)
    with pytest.raises(TypeError):
        pybbs.sign(secret_key, public_key, [])  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pybbs.verify(public_key, signature, [])  # type: ignore[call-arg]
    with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
        pybbs.sign(secret_key, public_key, [], ciphersuite=0)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
        pybbs.verify(public_key, signature, [], ciphersuite=SHA.value)  # type: ignore[arg-type]


def test_errors_do_not_contain_the_secret_key(suite: Ciphersuite) -> None:
    secret_key, _ = key_pair(suite)
    _, other_key = key_pair(suite, seed=1)
    with pytest.raises(pybbs.KeyMismatchError) as caught:
        pybbs.sign(secret_key, other_key, MESSAGES, ciphersuite=suite)
    text = str(caught.value)
    assert secret_key.hex() not in text.lower()
    assert repr(secret_key) not in text


messages_strategy = st.lists(st.binary(max_size=64), max_size=6)


@pytest.mark.oracle
@settings(max_examples=60, deadline=None)
@given(
    key_material=st.binary(min_size=32, max_size=64),
    header=st.binary(max_size=64),
    messages=messages_strategy,
)
def test_signatures_match_libbbs(
    suite: Ciphersuite, oracle: Oracle, key_material: bytes, header: bytes, messages: list[bytes]
) -> None:
    secret_key = pybbs.keygen(key_material, ciphersuite=suite)
    public_key = pybbs.sk_to_pk(secret_key)
    signature = pybbs.sign(secret_key, public_key, messages, header=header, ciphersuite=suite)
    assert signature == oracle.sign(secret_key, public_key, header, messages)
    assert pybbs.verify(public_key, signature, messages, header=header, ciphersuite=suite)
    assert oracle.verify(public_key, signature, header, messages)


@pytest.mark.oracle
@settings(max_examples=60, deadline=None)
@given(
    position=st.integers(min_value=0),
    value=st.integers(min_value=0, max_value=255),
    messages=messages_strategy,
)
def test_both_libraries_agree_on_mutated_signatures(
    suite: Ciphersuite, oracle: Oracle, position: int, value: int, messages: list[bytes]
) -> None:
    secret_key, public_key = key_pair(suite)
    signature = pybbs.sign(secret_key, public_key, messages, header=HEADER, ciphersuite=suite)
    mutated = bytearray(signature)
    mutated[position % len(mutated)] = value
    ours = pybbs.verify(public_key, bytes(mutated), messages, header=HEADER, ciphersuite=suite)
    assert ours == oracle.verify(public_key, bytes(mutated), HEADER, messages)
    assert ours == (bytes(mutated) == signature)
