# pybbs: BBS signatures for Python

pybbs implements the BBS signature scheme of
[draft-irtf-cfrg-bbs-signatures](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/),
with a C++ core on top of [blst](https://github.com/supranational/blst).

## What BBS does

An issuer signs a list of messages with one signature, for example the
attributes of a credential. The holder of the signature can later prove to a
verifier that they have a valid signature from that issuer while revealing
only some of the messages. The verifier learns the revealed messages and
nothing about the others.

Each proof is freshly randomized. Two proofs from the same signature cannot
be linked to each other or to the signature, except through the messages
they reveal. A proof also covers a presentation header chosen by the holder,
typically a nonce from the verifier, so it cannot be replayed elsewhere.

## Install

```sh
pip install pybbs
```

pybbs needs CPython 3.11 or newer and has no runtime dependencies. The
free-threaded build of CPython is supported. Building from source needs a
C++20 compiler and CMake 3.26 or newer.

The first release, 1.0.0, is in preparation.

## Quickstart

```python
from pybbs import Ciphersuite, PublicKey, SecretKey

suite = Ciphersuite.BLS12_381_SHA_256

# Issuer: make a key pair and sign the messages of a credential. The header
# is signed too, and every proof reveals it.
issuer_key = SecretKey.generate(ciphersuite=suite)
public_key = issuer_key.public_key()
messages = [b"name=Alice", b"birth_year=1990", b"country=NL", b"member_id=8812"]
header = b"membership-card/v1"
signature = issuer_key.sign(messages, header=header)

# Holder: check the credential on receipt.
assert public_key.verify(signature, messages, header=header)

# Holder: present the country only, bound to a nonce from the verifier.
nonce = b"nonce from the verifier"
proof = public_key.proof_gen(signature, messages, [2], header=header, presentation_header=nonce)

# Verifier: check the presentation against the issuer's public key.
issuer = PublicKey(public_key.to_bytes(), ciphersuite=suite)
assert issuer.proof_verify(proof, [b"country=NL"], [2], header=header, presentation_header=nonce)
```

Signatures and proofs are `bytes`. A key becomes bytes with `to_bytes()`
and comes back with `SecretKey(...)` or `PublicKey(...)`. Indexes count
from 0 and must be in ascending order.

The same operations exist as functions on bytes, named after the draft:

```python
import pybbs
from pybbs import Ciphersuite

suite = Ciphersuite.BLS12_381_SHAKE_256
secret_key = pybbs.generate_secret_key(ciphersuite=suite)
public_key = pybbs.sk_to_pk(secret_key)
messages = [b"first", b"second", b"third"]

signature = pybbs.sign(secret_key, public_key, messages, ciphersuite=suite)
assert pybbs.verify(public_key, signature, messages, ciphersuite=suite)

proof = pybbs.proof_gen(public_key, signature, messages, [0, 2], ciphersuite=suite)
assert pybbs.proof_verify(public_key, proof, [b"first", b"third"], [0, 2], ciphersuite=suite)
```

[docs/api.md](docs/api.md) describes every function, argument and error.

## Errors and checks

- `verify` and `proof_verify` return `False` for anything that does not
  verify, including malformed keys, signatures and proofs and inputs over
  the limits. They raise only `TypeError`, for an argument of the wrong
  type.
- `sign` checks that the public key belongs to the secret key.
  `proof_gen` checks that the signature verifies before it builds a proof.
- There is no default ciphersuite. The functions on bytes take it as a
  required keyword argument, and the key types carry it.
- Public inputs must be `bytes`. Secret keys and key material may also be a
  `bytearray`, which you can wipe after the call.

## Security

- Key generation, signing, verification and proof generation run in
  constant time with respect to secret data. Only proof verification, which
  sees public data alone, uses a faster variable-time method.
- Proof generation takes its random values from the operating system. If
  that fails it raises `RandomnessError` and does not fall back to anything
  else.
- Timing does reveal lengths: hashing takes longer for longer inputs, so a
  local observer can learn the number and lengths of undisclosed messages.
- The native code wipes buffers that held secrets. Python `bytes` cannot be
  wiped, and that includes undisclosed messages and secret keys held as
  `bytes`.
- On import, pybbs runs known-answer self-tests and refuses to load if one
  fails.

[SECURITY.md](SECURITY.md) has the threat model, what timing still reveals,
the limits of zeroization, the draft's privacy considerations, the cost of a
call at the limits, and how to report a vulnerability.

## Limits

A call takes at most 65,535 messages of up to 16 MiB each and 256 MiB in
total, a header and a presentation header of up to 16 MiB each. The draft
sets no limits on these. pybbs adds them to bound the memory and time a
single call can take. `proof_verify` checks the message count a proof
implies before doing any other work.

## Performance

On an Intel Core i7-7700 with 10 messages, Sign takes 1.2 ms, Verify 1.9 ms,
ProofGen 2.8 ms and ProofVerify 1.7 ms. That is faster than libbbs at 10 and
100 messages, except ProofGen at 10, and three to nine times as fast as
ursa-bbs-signatures. [docs/performance.md](docs/performance.md) has the full
table, the machine and what the comparison includes.

## Specification and test vectors

pybbs implements revision 15 of the draft, published in November 2026. The
draft is not an RFC yet. Its test vectors have not changed since June 2024.
If the final RFC changes the wire format, pybbs will follow it in a new
major version.

The tests check every official fixture of both ciphersuites, including the
intermediate values of each step, and compare pybbs with
[libbbs](https://github.com/Fraunhofer-AISEC/libbbs), an independent
implementation. [docs/interop.md](docs/interop.md) has the details, and
[docs/spec-map.md](docs/spec-map.md) maps each procedure of the draft to the
code and tests.

## Scope

pybbs 1.0 provides:

- KeyGen and SkToPk, and a key generator that draws key material from the
  operating system;
- Sign, Verify, ProofGen and ProofVerify of the BBS Signatures Interface,
  with optional headers, presentation headers and any set of disclosed
  messages;
- the BLS12-381-SHA-256 and BLS12-381-SHAKE-256 ciphersuites.

Not included in 1.0:

- blind signatures (draft-irtf-cfrg-bbs-blind-signatures) and per-verifier
  linkability (draft-irtf-cfrg-bbs-per-verifier-linkability);
- the W3C bbs-2023 cryptosuite and BBS for JSON Web Proofs, which need
  canonicalization and selective-disclosure layers on top of pybbs (see
  [docs/interop.md](docs/interop.md));
- older formats such as BbsBlsSignature2020 and the old draft used by
  ursa;
- messages passed as scalars, range proofs, and public keys in G1;
- the core operations as public API, since the draft allows only an
  Interface to call them.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. blst and the other bundled code
are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
