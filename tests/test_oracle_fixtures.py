"""libbbs, built here against our blst, agrees with the draft's fixtures.

This establishes that the oracle used in the differential tests is sound
before anything is compared with it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import vector_files

if TYPE_CHECKING:
    from libbbs_oracle import Oracle

pytestmark = pytest.mark.oracle


def from_hex(value: str) -> bytes:
    return bytes.fromhex(value)


def test_keypair_fixture(suite_directory: str, oracle: Oracle) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, "keypair.json")
    secret_key = oracle.keygen(
        from_hex(fixture["keyMaterial"]), from_hex(fixture["keyInfo"]), from_hex(fixture["keyDst"])
    )
    assert secret_key.hex() == fixture["keyPair"]["secretKey"]
    assert oracle.sk_to_pk(secret_key).hex() == fixture["keyPair"]["publicKey"]


@pytest.mark.parametrize("name", vector_files.bbs_fixture_names("signature"))
def test_signature_fixture(suite_directory: str, oracle: Oracle, name: str) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, name)
    public_key = from_hex(fixture["signerKeyPair"]["publicKey"])
    header = from_hex(fixture["header"])
    messages = [from_hex(message) for message in fixture["messages"]]
    signature = from_hex(fixture["signature"])

    assert oracle.verify(public_key, signature, header, messages) is fixture["result"]["valid"]
    if fixture["result"]["valid"]:
        secret_key = from_hex(fixture["signerKeyPair"]["secretKey"])
        assert oracle.sign(secret_key, public_key, header, messages) == signature


@pytest.mark.parametrize("name", vector_files.bbs_fixture_names("proof"))
def test_proof_fixture(suite_directory: str, oracle: Oracle, name: str) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, name)
    indexes = fixture["disclosedIndexes"]
    disclosed = [from_hex(fixture["messages"][index]) for index in indexes]
    accepted = oracle.proof_verify(
        from_hex(fixture["signerPublicKey"]),
        from_hex(fixture["proof"]),
        from_hex(fixture["header"]),
        from_hex(fixture["presentationHeader"]),
        disclosed,
        indexes,
    )
    assert accepted is fixture["result"]["valid"]


def test_proof_round_trip_through_the_oracle(suite_directory: str, oracle: Oracle) -> None:
    fixture = vector_files.bbs_fixture(suite_directory, "signature/signature004.json")
    public_key = from_hex(fixture["signerKeyPair"]["publicKey"])
    header = from_hex(fixture["header"])
    messages = [from_hex(message) for message in fixture["messages"]]
    indexes = [0, 3, 7]
    proof = oracle.proof_gen(
        public_key, from_hex(fixture["signature"]), header, b"nonce", messages, indexes
    )
    disclosed = [messages[index] for index in indexes]
    assert oracle.proof_verify(public_key, proof, header, b"nonce", disclosed, indexes)
    assert not oracle.proof_verify(public_key, proof, header, b"other", disclosed, indexes)
