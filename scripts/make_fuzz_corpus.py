#!/usr/bin/env python3
"""Write the seed corpus of each fuzz harness from the test vectors.

Run scripts/fetch_vectors.py first. The corpus goes to fuzz/corpus/<harness>/,
which is not committed. File names are the SHA-256 of the content, so running
this again changes nothing.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "vectors" / "external" / "bbs"
CORPUS = ROOT / "fuzz" / "corpus"
SUITES = ("bls12-381-sha-256", "bls12-381-shake-256")


def load(path: Path) -> dict[str, object]:
    """Read one fixture file."""
    loaded: dict[str, object] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def verify_seed(suite_index: int, fixture: dict[str, object]) -> bytes:
    """Encode a signature fixture in the input layout of fuzz/fuzz_verify.cpp."""
    key_pair = fixture["signerKeyPair"]
    messages = fixture["messages"]
    if not isinstance(key_pair, dict) or not isinstance(messages, list):
        msg = "a signature fixture needs signerKeyPair and messages"
        raise TypeError(msg)
    parts = [bytes.fromhex(str(fixture["header"]))] + [bytes.fromhex(m) for m in messages]
    seed = bytes([suite_index | (len(messages) << 1)])
    seed += bytes.fromhex(key_pair["publicKey"]) + bytes.fromhex(str(fixture["signature"]))
    return seed + b"".join(bytes([len(part)]) + part for part in parts)


def proof_verify_seed(suite_index: int, fixture: dict[str, object]) -> bytes:
    """Encode a proof fixture in the input layout of fuzz/fuzz_proof_verify.cpp."""
    messages = fixture["messages"]
    indexes = fixture["disclosedIndexes"]
    if not isinstance(messages, list) or not isinstance(indexes, list):
        msg = "a proof fixture needs messages and disclosedIndexes"
        raise TypeError(msg)
    proof = bytes.fromhex(str(fixture["proof"]))
    disclosed = [bytes.fromhex(messages[i]) for i in indexes if i < len(messages)]
    parts = [
        bytes.fromhex(str(fixture["header"])),
        bytes.fromhex(str(fixture["presentationHeader"])),
        *disclosed,
    ]
    seed = bytes([suite_index | (len(indexes) << 1)]) + bytes.fromhex(
        str(fixture["signerPublicKey"])
    )
    seed += len(proof).to_bytes(2, "big") + proof
    seed += b"".join(bytes([len(part)]) + part for part in parts)
    return seed + bytes(indexes)


def sign_seed(suite_index: int, fixture: dict[str, object]) -> bytes:
    """Encode a signature fixture as a Sign input of fuzz/fuzz_differential.cpp."""
    key_pair = fixture["signerKeyPair"]
    messages = fixture["messages"]
    if not isinstance(key_pair, dict) or not isinstance(messages, list):
        msg = "a signature fixture needs signerKeyPair and messages"
        raise TypeError(msg)
    parts = [bytes.fromhex(str(fixture["header"]))] + [bytes.fromhex(m) for m in messages]
    seed = bytes([suite_index | (len(messages) << 1)]) + bytes.fromhex(key_pair["secretKey"])
    return seed + b"".join(bytes([len(part)]) + part for part in parts)


def fixture_seeds() -> dict[str, set[bytes]]:
    """Collect public keys, signatures and proofs from the fixtures."""
    seeds: dict[str, set[bytes]] = {
        "fuzz_octets_to_pubkey": set(),
        "fuzz_octets_to_signature": set(),
        "fuzz_octets_to_proof": set(),
        "fuzz_expand_message": set(),
        "fuzz_verify": set(),
        "fuzz_proof_verify": set(),
        "fuzz_differential": set(),
    }
    for index, suite in enumerate(SUITES):
        for path in sorted((FIXTURES / suite / "signature").glob("*.json")):
            fixture = load(path)
            key_pair = fixture["signerKeyPair"]
            if not isinstance(key_pair, dict):
                msg = f"{path} has no signerKeyPair object"
                raise TypeError(msg)
            seeds["fuzz_octets_to_pubkey"].add(bytes.fromhex(key_pair["publicKey"]))
            seeds["fuzz_octets_to_signature"].add(bytes.fromhex(str(fixture["signature"])))
            seeds["fuzz_verify"].add(verify_seed(index, fixture))
            # fuzz_differential: the first octet chooses the operation.
            seeds["fuzz_differential"].add(b"\x00" + verify_seed(index, fixture))
            seeds["fuzz_differential"].add(b"\x02" + sign_seed(index, fixture))
        for path in sorted((FIXTURES / suite / "proof").glob("*.json")):
            fixture = load(path)
            seeds["fuzz_octets_to_proof"].add(bytes.fromhex(str(fixture["proof"])))
            seeds["fuzz_proof_verify"].add(proof_verify_seed(index, fixture))
            seeds["fuzz_differential"].add(b"\x01" + proof_verify_seed(index, fixture))
        h2s = load(FIXTURES / suite / "h2s.json")
        dst = bytes.fromhex(str(h2s["dst"]))
        message = bytes.fromhex(str(h2s["message"]))
        # Header of fuzz_expand_message: suite, output length, tag length, split.
        seeds["fuzz_expand_message"].add(bytes([index, 47, len(dst), 16]) + dst + message)
    return seeds


def main() -> int:
    """Write every seed and report the counts."""
    if not FIXTURES.is_dir():
        print(f"{FIXTURES} is missing; run scripts/fetch_vectors.py", file=sys.stderr)
        return 1
    for harness, seeds in sorted(fixture_seeds().items()):
        directory = CORPUS / harness
        directory.mkdir(parents=True, exist_ok=True)
        for seed in seeds:
            (directory / hashlib.sha256(seed).hexdigest()).write_bytes(seed)
        print(f"{harness}: {len(seeds)} seeds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
