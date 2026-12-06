"""ProofGen and ProofVerify."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

import pytest
import vector_files
from adversarial import BAD_SCALARS, POINT_SIZE, SCALAR_SIZE, bad_g1_points, bad_g2_points, scalar
from hypothesis import given, settings
from hypothesis import strategies as st

import pybbs
from pybbs import Ciphersuite, _limits, _native

if TYPE_CHECKING:
    from collections.abc import Iterator

    from libbbs_oracle import Oracle
    from native_hooks import Hooks

SHA = Ciphersuite.BLS12_381_SHA_256
SHAKE = Ciphersuite.BLS12_381_SHAKE_256
PROOF_FIXTURES = vector_files.bbs_fixture_names("proof")
VALID_FIXTURES = [
    "proof/proof001.json",
    "proof/proof002.json",
    "proof/proof003.json",
    "proof/proof014.json",
    "proof/proof015.json",
]
# The seed of the draft's mocked random scalars: the first 30 digits of pi.
MOCK_SEED = b"3.141592653589793238462643383279"
MESSAGES = [b"", b"first", bytes(range(100)), b"third", b"fourth"]
HEADER = b"header"
PRESENTATION_HEADER = b"nonce"


class Case:
    """The inputs and the expected outcome of one proof fixture."""

    def __init__(self, suite_directory: str, name: str) -> None:
        """Read the fixture file."""
        fixture = vector_files.bbs_fixture(suite_directory, name)
        self.public_key = bytes.fromhex(fixture["signerPublicKey"])
        self.signature = bytes.fromhex(fixture["signature"])
        self.header = bytes.fromhex(fixture["header"])
        self.presentation_header = bytes.fromhex(fixture["presentationHeader"])
        self.messages = [bytes.fromhex(message) for message in fixture["messages"]]
        self.indexes: list[int] = fixture["disclosedIndexes"]
        self.proof = bytes.fromhex(fixture["proof"])
        self.valid: bool = fixture["result"]["valid"]
        self.trace: dict[str, object] = fixture["trace"]

    def disclosed(self) -> list[bytes]:
        """Return the disclosed messages, or the first ones for out-of-range indexes."""
        return [self.messages[index] for index in self.indexes if index < len(self.messages)]

    def verify(self, suite: Ciphersuite, proof: bytes | None = None) -> bool:
        """Run proof_verify on the fixture, or on another proof with the same inputs."""
        return pybbs.proof_verify(
            self.public_key,
            self.proof if proof is None else proof,
            self.disclosed(),
            self.indexes,
            header=self.header,
            presentation_header=self.presentation_header,
            ciphersuite=suite,
        )


class Signed:
    """A key pair and a signature over MESSAGES."""

    def __init__(self, suite: Ciphersuite, seed: int = 0) -> None:
        """Make the key pair and sign."""
        self.suite = suite
        self.secret_key = pybbs.keygen(bytes([seed]) * 32, ciphersuite=suite)
        self.public_key = pybbs.sk_to_pk(self.secret_key)
        self.signature = pybbs.sign(
            self.secret_key, self.public_key, MESSAGES, header=HEADER, ciphersuite=suite
        )

    def prove(self, indexes: list[int], messages: list[bytes] | None = None) -> bytes:
        """Return a proof that discloses the messages at indexes."""
        return pybbs.proof_gen(
            self.public_key,
            self.signature,
            MESSAGES if messages is None else messages,
            indexes,
            header=HEADER,
            presentation_header=PRESENTATION_HEADER,
            ciphersuite=self.suite,
        )

    def check(  # noqa: PLR0913
        self,
        proof: bytes,
        indexes: list[int],
        *,
        messages: list[bytes] | None = None,
        public_key: bytes | None = None,
        header: bytes = HEADER,
        presentation_header: bytes = PRESENTATION_HEADER,
        suite: Ciphersuite | None = None,
    ) -> bool:
        """Run proof_verify with the disclosed messages, or with others."""
        disclosed = [MESSAGES[index] for index in indexes] if messages is None else messages
        return pybbs.proof_verify(
            self.public_key if public_key is None else public_key,
            proof,
            disclosed,
            indexes,
            header=header,
            presentation_header=presentation_header,
            ciphersuite=self.suite if suite is None else suite,
        )


@pytest.fixture
def mocked_random(hooks: Hooks, suite_number: int) -> Iterator[None]:
    dst = hooks.api_id(suite_number) + b"MOCK_RANDOM_SCALARS_DST_"
    hooks.use_seeded_random(suite_number, MOCK_SEED, dst)
    try:
        yield
    finally:
        hooks.use_os_random()


@pytest.fixture
def failing_random(hooks: Hooks) -> Iterator[None]:
    hooks.set_random_failure(True)
    try:
        yield
    finally:
        hooks.set_random_failure(False)


@pytest.mark.parametrize("name", PROOF_FIXTURES)
def test_proof_fixture(suite_directory: str, suite: Ciphersuite, name: str) -> None:
    case = Case(suite_directory, name)
    assert case.verify(suite) is case.valid


def test_the_mock_seed_is_the_one_of_the_draft() -> None:
    assert MOCK_SEED.hex() == "332e313431353932363533353839373933323338343632363433333833323739"


@pytest.mark.hooks
@pytest.mark.usefixtures("mocked_random")
@pytest.mark.parametrize("name", VALID_FIXTURES)
def test_proof_gen_matches_the_fixture(suite_directory: str, suite: Ciphersuite, name: str) -> None:
    case = Case(suite_directory, name)
    proof = pybbs.proof_gen(
        case.public_key,
        case.signature,
        case.messages,
        case.indexes,
        header=case.header,
        presentation_header=case.presentation_header,
        ciphersuite=suite,
    )
    assert proof == case.proof


@pytest.mark.hooks
@pytest.mark.parametrize("name", VALID_FIXTURES)
def test_proof_trace(hooks: Hooks, suite_directory: str, suite_number: int, name: str) -> None:
    case = Case(suite_directory, name)
    trace = case.trace
    domain, t1, t2, challenge = hooks.proof_trace(
        suite_number,
        case.public_key,
        case.proof,
        case.header,
        case.presentation_header,
        case.disclosed(),
        case.indexes,
    )
    assert [domain.hex(), t1.hex(), t2.hex(), challenge.hex()] == [
        trace["domain"],
        trace["T1"],
        trace["T2"],
        trace["challenge"],
    ]
    # Abar, Bbar and D are the first three points of the proof.
    points = [case.proof[i * POINT_SIZE : (i + 1) * POINT_SIZE].hex() for i in range(3)]
    assert points == [trace["A_bar"], trace["B_bar"], trace["D"]]
    random = trace["random_scalars"]
    assert isinstance(random, dict)
    undisclosed = len(case.messages) - len(case.indexes)
    dst = hooks.api_id(suite_number) + b"MOCK_RANDOM_SCALARS_DST_"
    mocked = hooks.seeded_random_scalars(suite_number, MOCK_SEED, dst, 5 + undisclosed)
    expected = [random[key] for key in ("r1", "r2", "e_tilde", "r1_tilde", "r3_tilde")]
    assert [value.hex() for value in mocked] == expected + random["m_tilde_scalars"]


@pytest.mark.parametrize("name", VALID_FIXTURES)
def test_every_bit_flip_of_a_fixture_proof_fails(
    suite_directory: str, suite: Ciphersuite, name: str
) -> None:
    case = Case(suite_directory, name)

    def flipped_verifies(bit: int) -> bool:
        flipped = bytearray(case.proof)
        flipped[bit // 8] ^= 0x80 >> (bit % 8)
        return case.verify(suite, bytes(flipped))

    # proof_verify releases the GIL, so the flips run side by side.
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 2) as pool:
        accepted = [
            bit
            for bit, verified in enumerate(pool.map(flipped_verifies, range(len(case.proof) * 8)))
            if verified
        ]
    assert accepted == []


@pytest.mark.parametrize(
    "indexes", [[], [0], [4], [0, 1, 2, 3, 4], [1, 3], [0, 2, 4], [2]], ids=str
)
def test_every_disclosure_pattern_round_trips(suite: Ciphersuite, indexes: list[int]) -> None:
    signed = Signed(suite)
    proof = signed.prove(indexes)
    assert len(proof) == 272 + 32 * (len(MESSAGES) - len(indexes))
    assert signed.check(proof, indexes)


def test_no_messages_at_all(suite: Ciphersuite) -> None:
    secret_key, public_key = Signed(suite).secret_key, Signed(suite).public_key
    signature = pybbs.sign(secret_key, public_key, [], ciphersuite=suite)
    proof = pybbs.proof_gen(public_key, signature, [], [], ciphersuite=suite)
    assert len(proof) == 272
    assert pybbs.proof_verify(public_key, proof, [], [], ciphersuite=suite)
    assert not pybbs.proof_verify(public_key, proof, [b""], [0], ciphersuite=suite)


def test_proof_gen_is_randomized(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    proofs = {signed.prove([1, 3]) for _ in range(5)}
    assert len(proofs) == 5
    assert all(signed.check(proof, [1, 3]) for proof in proofs)


def test_any_change_makes_proof_verify_fail(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    indexes = [0, 2, 4]
    proof = signed.prove(indexes)
    other_key = Signed(suite, seed=1).public_key
    assert signed.check(proof, indexes)
    assert not signed.check(proof, indexes, public_key=other_key)
    assert not signed.check(proof, indexes, header=b"other")
    assert not signed.check(proof, indexes, presentation_header=b"other")
    assert not signed.check(proof, indexes, presentation_header=b"")
    assert not signed.check(proof, indexes, messages=[b"x", MESSAGES[2], MESSAGES[4]])
    assert not signed.check(proof, indexes, messages=[MESSAGES[0], MESSAGES[4], MESSAGES[2]])
    # The same number of indexes, pointing elsewhere.
    for other in ([0, 2, 3], [1, 2, 4], [0, 1, 4]):
        assert not signed.check(proof, other, messages=[MESSAGES[i] for i in other])


def test_the_ciphersuites_do_not_verify_each_other() -> None:
    for suite, other in ((SHA, SHAKE), (SHAKE, SHA)):
        signed = Signed(suite)
        proof = signed.prove([1])
        assert not signed.check(proof, [1], suite=other)


def test_proof_gen_refuses_a_signature_that_does_not_verify(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    other = Signed(suite, seed=1)
    with pytest.raises(pybbs.InvalidSignatureError, match="does not verify"):
        signed.prove([0], messages=[b"changed", *MESSAGES[1:]])
    with pytest.raises(pybbs.InvalidSignatureError):
        pybbs.proof_gen(other.public_key, signed.signature, MESSAGES, [0], ciphersuite=suite)
    with pytest.raises(pybbs.InvalidSignatureError):
        pybbs.proof_gen(signed.public_key, signed.signature, MESSAGES, [0], ciphersuite=suite)
    forged = signed.signature[:POINT_SIZE] + scalar(5)
    with pytest.raises(pybbs.InvalidSignatureError):
        pybbs.proof_gen(signed.public_key, forged, MESSAGES, [0], header=HEADER, ciphersuite=suite)


@pytest.mark.parametrize("name", sorted(bad_g1_points()))
def test_proof_gen_refuses_a_malformed_signature(suite: Ciphersuite, name: str) -> None:
    signed = Signed(suite)
    forged = bad_g1_points()[name] + signed.signature[POINT_SIZE:]
    with pytest.raises(pybbs.InvalidInputError):
        pybbs.proof_gen(signed.public_key, forged, MESSAGES, [0], header=HEADER, ciphersuite=suite)


@pytest.mark.parametrize("value", BAD_SCALARS)
def test_proof_gen_refuses_a_signature_scalar_outside_the_range(
    suite: Ciphersuite, value: int
) -> None:
    signed = Signed(suite)
    forged = signed.signature[:POINT_SIZE] + scalar(value)
    with pytest.raises(pybbs.InvalidInputError, match="scalar"):
        pybbs.proof_gen(signed.public_key, forged, MESSAGES, [0], header=HEADER, ciphersuite=suite)


@pytest.mark.parametrize("name", sorted(bad_g2_points()))
def test_bad_public_keys(suite: Ciphersuite, name: str) -> None:
    signed = Signed(suite)
    proof = signed.prove([0])
    key = bad_g2_points()[name]
    with pytest.raises(pybbs.InvalidInputError):
        pybbs.proof_gen(key, signed.signature, MESSAGES, [0], header=HEADER, ciphersuite=suite)
    assert not signed.check(proof, [0], public_key=key)


BAD_INDEXES = [
    [1, 0],
    [0, 0],
    [2, 2, 3],
    [5],
    [-1],
    [0, 5],
    [0, 1, 2, 3, 4, 5],
    [2**64],
    [-(2**70)],
]


@pytest.mark.parametrize("indexes", BAD_INDEXES, ids=str)
def test_bad_indexes(suite: Ciphersuite, indexes: list[int]) -> None:
    signed = Signed(suite)
    proof = signed.prove([0, 1])
    with pytest.raises(pybbs.InvalidInputError, match="strictly ascending"):
        signed.prove(indexes)
    messages = [b"m"] * len(indexes)
    assert not signed.check(proof, indexes, messages=messages)


def test_unsorted_indexes_are_refused_not_sorted(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    proof = signed.prove([1, 3])
    assert signed.check(proof, [1, 3])
    assert not signed.check(proof, [3, 1], messages=[MESSAGES[3], MESSAGES[1]])
    assert not signed.check(proof, [3, 1], messages=[MESSAGES[1], MESSAGES[3]])


@pytest.mark.parametrize("indexes", [[True], [0, False], [1.0], ["0"], [None]], ids=str)
def test_indexes_have_to_be_ints(suite: Ciphersuite, indexes: list[object]) -> None:
    signed = Signed(suite)
    proof = signed.prove([0])
    with pytest.raises(TypeError, match="disclosed_indexes must be an int"):
        signed.prove(indexes)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="disclosed_indexes must be an int"):
        signed.check(proof, indexes, messages=[b""] * len(indexes))  # type: ignore[arg-type]


@pytest.mark.parametrize("indexes", [0, "01", b"\x00", bytearray(1), None, {0}], ids=repr)
def test_indexes_have_to_be_a_sequence(suite: Ciphersuite, indexes: object) -> None:
    signed = Signed(suite)
    with pytest.raises(TypeError, match="disclosed_indexes must be a sequence of ints"):
        signed.prove(indexes)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="disclosed_indexes must be a sequence of ints"):
        pybbs.proof_verify(signed.public_key, bytes(272), [], indexes, ciphersuite=suite)  # type: ignore[arg-type]


def test_index_and_message_counts_must_match(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    proof = signed.prove([0, 1])
    assert not signed.check(proof, [0, 1], messages=[MESSAGES[0]])
    assert not signed.check(proof, [0, 1], messages=[MESSAGES[0], MESSAGES[1], b""])


def test_tuple_inputs_are_accepted(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    proof = pybbs.proof_gen(
        signed.public_key,
        signed.signature,
        tuple(MESSAGES),
        (1, 2),
        header=HEADER,
        ciphersuite=suite,
    )
    assert pybbs.proof_verify(
        signed.public_key,
        proof,
        (MESSAGES[1], MESSAGES[2]),
        (1, 2),
        header=HEADER,
        ciphersuite=suite,
    )


@pytest.mark.parametrize("delta", [-272, -1, 1, 31, 33, -31])
def test_proof_of_another_length_fails(suite: Ciphersuite, delta: int) -> None:
    signed = Signed(suite)
    proof = signed.prove([0, 1])
    resized = (proof + bytes(64))[: len(proof) + delta]
    assert not signed.check(resized, [0, 1])


def test_a_proof_with_one_scalar_less_or_more_fails(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    proof = signed.prove([0, 1])
    assert not signed.check(proof[:-SCALAR_SIZE], [0, 1])
    assert not signed.check(proof + scalar(1), [0, 1])
    assert not signed.check(proof[:-SCALAR_SIZE], [0, 1, 2], messages=MESSAGES[:3])


def test_proof_message_count_limit(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    largest = bytes(_limits.PROOF_SIZE_FLOOR + _limits.MAX_MESSAGES * SCALAR_SIZE)
    # A zero proof never verifies, but it gets past the length check.
    assert not signed.check(largest, [], messages=[])
    # One scalar more implies too many messages.
    assert not signed.check(largest + bytes(SCALAR_SIZE), [], messages=[])
    # So does the largest proof with one disclosed message on top.
    assert not signed.check(largest, [0], messages=[b""])


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("name", sorted(bad_g1_points()))
def test_proof_with_a_bad_point_fails(suite: Ciphersuite, position: int, name: str) -> None:
    signed = Signed(suite)
    proof = bytearray(signed.prove([0, 1]))
    proof[position * POINT_SIZE : (position + 1) * POINT_SIZE] = bad_g1_points()[name]
    assert not signed.check(bytes(proof), [0, 1])


@pytest.mark.parametrize("position", range(7))
@pytest.mark.parametrize("value", BAD_SCALARS)
def test_proof_with_a_bad_scalar_fails(suite: Ciphersuite, position: int, value: int) -> None:
    signed = Signed(suite)
    proof = bytearray(signed.prove([0, 1, 2]))
    start = 3 * POINT_SIZE + position * SCALAR_SIZE
    proof[start : start + SCALAR_SIZE] = scalar(value)
    assert not signed.check(bytes(proof), [0, 1, 2])


def test_limits(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    proof = signed.prove([])
    longest = bytes(_limits.MAX_MESSAGE_SIZE)
    too_long = bytes(_limits.MAX_HEADER_SIZE + 1)
    with pytest.raises(pybbs.InvalidInputError, match="header must be 0 to"):
        pybbs.proof_gen(
            signed.public_key, signed.signature, MESSAGES, [], header=too_long, ciphersuite=suite
        )
    with pytest.raises(pybbs.InvalidInputError, match="presentation_header must be 0 to"):
        pybbs.proof_gen(
            signed.public_key,
            signed.signature,
            MESSAGES,
            [],
            presentation_header=too_long,
            ciphersuite=suite,
        )
    with pytest.raises(pybbs.InvalidInputError, match="messages must be at most"):
        pybbs.proof_gen(
            signed.public_key, signed.signature, [longest + b"x"], [], ciphersuite=suite
        )
    assert not signed.check(proof, [], header=too_long)
    assert not signed.check(proof, [], presentation_header=too_long)
    assert not signed.check(signed.prove([0]), [0], messages=[longest + b"x"])


def test_the_largest_presentation_header_is_accepted(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    presentation_header = bytes(_limits.MAX_PRESENTATION_HEADER_SIZE)
    proof = pybbs.proof_gen(
        signed.public_key,
        signed.signature,
        MESSAGES,
        [1],
        header=HEADER,
        presentation_header=presentation_header,
        ciphersuite=suite,
    )
    assert signed.check(proof, [1], presentation_header=presentation_header)


@pytest.mark.parametrize("size", [0, 95, 97])
def test_keys_and_signatures_of_other_lengths(suite: Ciphersuite, size: int) -> None:
    signed = Signed(suite)
    proof = signed.prove([0])
    key = (signed.public_key * 2)[:size]
    signature = (signed.signature + bytes(1))[: size - 16]
    with pytest.raises(pybbs.InvalidInputError, match="public_key must be 96 bytes"):
        pybbs.proof_gen(key, signed.signature, MESSAGES, [0], ciphersuite=suite)
    with pytest.raises(pybbs.InvalidInputError, match="signature must be 80 bytes"):
        pybbs.proof_gen(signed.public_key, signature, MESSAGES, [0], ciphersuite=suite)
    assert not signed.check(proof, [0], public_key=key)


@pytest.mark.parametrize("value", ["text", bytearray(96), memoryview(bytes(96)), None])
def test_public_inputs_have_to_be_bytes(suite: Ciphersuite, value: Any) -> None:  # noqa: ANN401
    signed = Signed(suite)
    proof = signed.prove([0])
    gen = {
        "public_key": signed.public_key,
        "signature": signed.signature,
        "header": b"",
        "presentation_header": b"",
    }
    check = {
        "public_key": signed.public_key,
        "proof": proof,
        "header": b"",
        "presentation_header": b"",
    }
    for name in gen:
        with pytest.raises(TypeError, match=f"^{name} must be bytes"):
            pybbs.proof_gen(
                messages=MESSAGES, disclosed_indexes=[0], ciphersuite=suite, **{**gen, name: value}
            )
    for name in check:
        with pytest.raises(TypeError, match=f"^{name} must be bytes"):
            pybbs.proof_verify(
                disclosed_messages=[b""],
                disclosed_indexes=[0],
                ciphersuite=suite,
                **{**check, name: value},
            )


@pytest.mark.parametrize(
    "messages", ["text", b"bytes", None, [b"ok", "text"], [bytearray(1)]], ids=repr
)
def test_messages_have_to_be_a_sequence_of_bytes(suite: Ciphersuite, messages: object) -> None:
    signed = Signed(suite)
    with pytest.raises(TypeError, match="messages"):
        pybbs.proof_gen(signed.public_key, signed.signature, messages, [], ciphersuite=suite)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="disclosed_messages"):
        pybbs.proof_verify(signed.public_key, bytes(272), messages, [], ciphersuite=suite)  # type: ignore[arg-type]


def test_the_ciphersuite_is_a_required_enum_keyword() -> None:
    signed = Signed(SHA)
    proof = signed.prove([])
    with pytest.raises(TypeError):
        pybbs.proof_gen(signed.public_key, signed.signature, MESSAGES, [])  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pybbs.proof_verify(signed.public_key, proof, [], [])  # type: ignore[call-arg]
    with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
        pybbs.proof_gen(signed.public_key, signed.signature, MESSAGES, [], ciphersuite=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"ciphersuite must be a pybbs\.Ciphersuite"):
        pybbs.proof_verify(signed.public_key, proof, [], [], ciphersuite=None)  # type: ignore[arg-type]


@pytest.mark.hooks
@pytest.mark.usefixtures("failing_random")
def test_proof_gen_raises_when_the_random_source_fails(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    with pytest.raises(pybbs.RandomnessError):
        signed.prove([0])


def test_the_native_module_checks_its_inputs_itself(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    proof = signed.prove([0])
    number = list(Ciphersuite).index(suite)
    pk, sig = signed.public_key, signed.signature
    too_long = bytes(_limits.MAX_HEADER_SIZE + 1)
    raising = [
        (pk, sig, b"", b"", MESSAGES, [1, 0]),
        (pk, sig, b"", b"", MESSAGES, [-1]),
        (pk, sig, b"", b"", MESSAGES, [2**70]),
        (pk, sig, b"", b"", MESSAGES, [0] * (_limits.MAX_MESSAGES + 1)),
        (pk, sig, too_long, b"", MESSAGES, []),
        (pk, sig, b"", too_long, MESSAGES, []),
        (pk[:95], sig, HEADER, b"", MESSAGES, []),
    ]
    for arguments in raising:
        with pytest.raises(pybbs.InvalidInputError):
            _native.proof_gen(number, *arguments)
    with pytest.raises(pybbs.InvalidSignatureError):
        _native.proof_gen(number, pk, sig, b"", b"", MESSAGES, [])
    failing = [
        (pk, proof, HEADER, PRESENTATION_HEADER, [MESSAGES[0]], [5]),
        (pk, proof, HEADER, PRESENTATION_HEADER, [MESSAGES[0]], [-1]),
        (pk, proof, HEADER, PRESENTATION_HEADER, [MESSAGES[0]], [2**70]),
        (pk, proof, HEADER, PRESENTATION_HEADER, [], [0] * (_limits.MAX_MESSAGES + 1)),
        (pk, proof, HEADER, PRESENTATION_HEADER, [], [0]),
        (pk, proof[:-1], HEADER, PRESENTATION_HEADER, [MESSAGES[0]], [0]),
        (pk[:95], proof, HEADER, PRESENTATION_HEADER, [MESSAGES[0]], [0]),
        (pk, proof, too_long, PRESENTATION_HEADER, [MESSAGES[0]], [0]),
    ]
    assert _native.proof_verify(number, pk, proof, HEADER, PRESENTATION_HEADER, [MESSAGES[0]], [0])
    for arguments in failing:
        assert not _native.proof_verify(number, *arguments)
    for function, extra in ((_native.proof_gen, sig), (_native.proof_verify, proof)):
        with pytest.raises(TypeError, match="each disclosed index must be an int"):
            function(number, pk, extra, b"", b"", [b""], [True])


def test_errors_do_not_contain_messages(suite: Ciphersuite) -> None:
    signed = Signed(suite)
    secret = b"secret message that must stay hidden"
    with pytest.raises(pybbs.InvalidSignatureError) as caught:
        signed.prove([0], messages=[secret, *MESSAGES[1:]])
    assert secret.decode() not in str(caught.value)
    assert secret.hex() not in str(caught.value)


# T2 sums L + 3 points, and blst switches to Pippenger's method at 32.
MANY_MESSAGES = [bytes([i]) * (i % 7) for i in range(70)]
MANY_INDEXES = [0, 5, 31, 69]


def many_message_proof(suite: Ciphersuite) -> tuple[bytes, bytes, bytes]:
    secret_key = pybbs.keygen(bytes(32), ciphersuite=suite)
    public_key = pybbs.sk_to_pk(secret_key)
    signature = pybbs.sign(secret_key, public_key, MANY_MESSAGES, ciphersuite=suite)
    proof = pybbs.proof_gen(public_key, signature, MANY_MESSAGES, MANY_INDEXES, ciphersuite=suite)
    return public_key, signature, proof


def test_a_proof_over_many_messages(suite: Ciphersuite) -> None:
    public_key, _, proof = many_message_proof(suite)
    disclosed = [MANY_MESSAGES[index] for index in MANY_INDEXES]
    assert pybbs.proof_verify(public_key, proof, disclosed, MANY_INDEXES, ciphersuite=suite)
    disclosed[2] = b"other"
    assert not pybbs.proof_verify(public_key, proof, disclosed, MANY_INDEXES, ciphersuite=suite)


@pytest.mark.oracle
def test_proofs_over_many_messages_cross_verify_with_libbbs(
    suite: Ciphersuite, oracle: Oracle
) -> None:
    public_key, signature, ours = many_message_proof(suite)
    disclosed = [MANY_MESSAGES[index] for index in MANY_INDEXES]
    assert oracle.proof_verify(public_key, ours, b"", b"", disclosed, MANY_INDEXES)
    theirs = oracle.proof_gen(public_key, signature, b"", b"", MANY_MESSAGES, MANY_INDEXES)
    assert pybbs.proof_verify(public_key, theirs, disclosed, MANY_INDEXES, ciphersuite=suite)


messages_strategy = st.lists(st.binary(max_size=40), max_size=6)


@st.composite
def disclosures(draw: st.DrawFn) -> tuple[list[bytes], list[int]]:
    messages = draw(messages_strategy)
    chosen = draw(st.sets(st.integers(min_value=0, max_value=max(len(messages) - 1, 0))))
    return messages, sorted(index for index in chosen if index < len(messages))


@pytest.mark.oracle
@settings(max_examples=40, deadline=None)
@given(
    case=disclosures(), header=st.binary(max_size=40), presentation_header=st.binary(max_size=40)
)
def test_proofs_cross_verify_with_libbbs(
    suite: Ciphersuite,
    oracle: Oracle,
    case: tuple[list[bytes], list[int]],
    header: bytes,
    presentation_header: bytes,
) -> None:
    messages, indexes = case
    secret_key = pybbs.keygen(bytes(32), ciphersuite=suite)
    public_key = pybbs.sk_to_pk(secret_key)
    signature = pybbs.sign(secret_key, public_key, messages, header=header, ciphersuite=suite)
    disclosed = [messages[index] for index in indexes]
    ours = pybbs.proof_gen(
        public_key,
        signature,
        messages,
        indexes,
        header=header,
        presentation_header=presentation_header,
        ciphersuite=suite,
    )
    assert oracle.proof_verify(public_key, ours, header, presentation_header, disclosed, indexes)
    theirs = oracle.proof_gen(public_key, signature, header, presentation_header, messages, indexes)
    assert pybbs.proof_verify(
        public_key,
        theirs,
        disclosed,
        indexes,
        header=header,
        presentation_header=presentation_header,
        ciphersuite=suite,
    )


@pytest.mark.oracle
@settings(max_examples=60, deadline=None)
@given(position=st.integers(min_value=0), value=st.integers(min_value=0, max_value=255))
def test_both_libraries_agree_on_mutated_proofs(
    suite: Ciphersuite, oracle: Oracle, position: int, value: int
) -> None:
    signed = Signed(suite)
    indexes = [1, 3]
    disclosed = [MESSAGES[index] for index in indexes]
    proof = signed.prove(indexes)
    mutated = bytearray(proof)
    mutated[position % len(mutated)] = value
    ours = signed.check(bytes(mutated), indexes)
    theirs = oracle.proof_verify(
        signed.public_key, bytes(mutated), HEADER, PRESENTATION_HEADER, disclosed, indexes
    )
    assert ours == theirs == (bytes(mutated) == proof)
