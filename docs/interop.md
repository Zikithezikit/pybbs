# Interoperability

pybbs follows draft-irtf-cfrg-bbs-signatures-15 byte for byte. Keys,
signatures and proofs use the draft's encodings: 32-byte secret keys,
96-byte compressed G2 public keys, 80-byte signatures and proofs of
272 + 32U bytes. Any other implementation of the same revision and
ciphersuite reads them.

## The official fixtures

`scripts/fetch_vectors.py` downloads the fixtures of the draft's repository,
[decentralized-identity/bbs-signature](https://github.com/decentralized-identity/bbs-signature),
at commit `140c3a2508dd239f8a3ef1e8b1d48fa51bafda9d`, and checks each file
against the SHA-256 in `tests/vectors/manifest.json`. A missing or changed
file fails the test run. The fixture files themselves last changed on
2024-06-03.

For both ciphersuites the tests check the key pair, the generators and P1,
message mapping, hash_to_scalar, the mocked random scalars, and all 10
signature and 15 proof cases, including those that must fail. pybbs
reproduces the valid signatures and proofs byte for byte, the proofs with
the draft's mocked random scalars in a test build. The intermediate trace
values of the fixtures (`domain`, `B`, `Abar`, `Bbar`, `D`, `T1`, `T2`, the
challenge and the random scalars) are compared too, so a failure points at
the step that went wrong.

One detail when comparing with the fixtures: KeyGen's `key_dst` defaults to
`ciphersuite_id || "KEYGEN_DST_"`, as section 3.4.1 says. The key pair
fixtures use `api_id || "KEYGEN_DST_"`, so the tests pass that tag
explicitly.

## libbbs

[libbbs](https://github.com/Fraunhofer-AISEC/libbbs) is an independent C
implementation of the same draft. The tests use it as an oracle, pinned at
commit `a584c13b3c6d9337b0b37f040bc747d2dadc294e`. It is built from source
by `scripts/check.sh` (CMake option `PYBBS_BUILD_ORACLE`) and is never
shipped.

libbbs's own build fetches blst's master branch, so pybbs compiles its
sources against the pinned blst instead. Its SHAKE-256, expand_message and
protocol code are its own. Both libraries use blst's `map_to_g1`, so for
hash-to-curve the comparison is independent only above that function.

| Check | Test |
|---|---|
| libbbs passes the official fixtures, so the oracle itself is sound | test_oracle_fixtures.py |
| KeyGen and SkToPk give the same keys for random inputs, and for the largest inputs | test_keys.py::test_keys_match_libbbs, test_largest_keygen_inputs_match_libbbs |
| Both sign random messages and headers to the same bytes, and each verifies the other's signatures | test_signatures.py::test_signatures_match_libbbs |
| Both accept or reject the same mutated signatures | test_signatures.py::test_both_libraries_agree_on_mutated_signatures |
| Each verifies the other's proofs for random messages, disclosures, headers and presentation headers | test_proofs.py::test_proofs_cross_verify_with_libbbs |
| The same over 70 messages, where pybbs's verifier takes blst's Pippenger path | test_proofs.py::test_proofs_over_many_messages_cross_verify_with_libbbs |
| Both accept or reject the same mutated proofs | test_proofs.py::test_both_libraries_agree_on_mutated_proofs |

The random cases come from Hypothesis. The oracle tests run in the gate
job of CI on Linux, and locally through `scripts/check.sh`.

The fuzz harness `fuzz/fuzz_differential.cpp` makes the same comparisons on
inputs that libFuzzer mutates from the fixtures: both libraries accept or
refuse each Verify and ProofVerify input, and both refuse a secret key or
give the same public key and signature for it.

The harness does not pass libbbs disclosed indexes that are out of order,
repeated or out of range. For those, libbbs's `bbs_proof_verify` counts more
undisclosed messages than the proof holds and reads past its end before it
refuses the proof. The harness found this within a minute. pybbs refuses
such indexes before it reads the proof, and the harness checks that it does.

## JSON Web Proofs

[draft-ietf-jose-json-proof-algorithms-15](https://datatracker.ietf.org/doc/draft-ietf-jose-json-proof-algorithms/)
defines the JPA algorithm `BBS` (section 7.3) on the BLS12-381-SHA-256
ciphersuite. It uses the four Interface operations directly:

| JWP step | pybbs call |
|---|---|
| Issuance | `sign(sk, pk, payloads, header=issuer_header, ciphersuite=Ciphersuite.BLS12_381_SHA_256)` |
| Issuance proof verification | `verify(pk, signature, payloads, header=issuer_header, ...)` |
| Presentation | `proof_gen(pk, signature, payloads, disclosed_indexes, header=issuer_header, presentation_header=presentation_header, ...)` |
| Presentation verification | `proof_verify(pk, proof, disclosed_payloads, disclosed_indexes, header=issuer_header, presentation_header=presentation_header, ...)` |

So pybbs covers the cryptography of the `BBS` algorithm. A JWP library
still needs the JWP serializations and header handling of
[draft-ietf-jose-json-web-proof](https://datatracker.ietf.org/doc/draft-ietf-jose-json-web-proof/),
and the JWK or COSE key representation of
[draft-ietf-cose-bls-key-representations](https://datatracker.ietf.org/doc/draft-ietf-cose-bls-key-representations/),
which pybbs does not parse. pybbs takes and returns the raw key bytes.

[draft-ietf-jose-jwp-modular-bbs-00](https://datatracker.ietf.org/doc/draft-ietf-jose-jwp-modular-bbs/)
builds a different profile, `BBS-MOD`, which pybbs cannot serve. It calls
the core operations of Blind BBS directly, with its own ciphersuite
identifier and `api_id`, passes some messages as scalars without hashing
them, and exposes Pedersen commitments for sub-proofs. It would need blind
signatures, public core operations with a caller-chosen `api_id`, and
messages as scalars, all of which are out of scope for 1.0.

## W3C bbs-2023

The W3C [Data Integrity BBS Cryptosuites v1.0](https://www.w3.org/TR/vc-di-bbs/)
(a Candidate Recommendation Draft, 10 September 2026) defines `bbs-2023`.
It says the SHA-256 ciphersuite SHOULD be used.

Its baseline feature maps onto pybbs:

- the issuer signs with Sign, with `bbsHeader` (the SHA-256 hashes of the
  canonical proof options and the mandatory statements, concatenated) as
  the header, and the non-mandatory canonical N-Quads statements, as UTF-8,
  as the messages;
- the holder derives a proof with ProofGen, passing its presentation header
  and the selected indexes;
- the verifier checks it with ProofVerify.

Everything else is the work of a Data Integrity library on top of pybbs:
RDF Dataset Canonicalization with HMAC-based blank node labels, JSON
Pointer selection of mandatory and selective statements, the CBOR encoding
of the base and derived proof values, and the Multikey encoding of the
public key.

The optional features of bbs-2023 (anonymous holder binding, pseudonyms,
and holder binding with pseudonyms) use the Blind BBS and per-verifier
linkability drafts. pybbs 1.0 does not implement either.
