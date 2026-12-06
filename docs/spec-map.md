# Map of the draft to the code

pybbs implements
[draft-irtf-cfrg-bbs-signatures-15](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/15/).
Section numbers below are those of revision 15. Each row names the code
that implements a procedure and the tests that cover it.

C++ functions are in `src/core` unless the row says otherwise. Python tests
are in `tests/`, C++ tests in `tests/cpp/` and fuzz harnesses in `fuzz/`.
Tests marked "fixtures" check the official test vectors of the draft
repository, pinned in `tests/vectors/manifest.json`. Tests marked "libbbs"
compare with [libbbs](https://github.com/Fraunhofer-AISEC/libbbs) as an
independent implementation (see [interop.md](interop.md)).

## Key generation (3.4)

| Section | Procedure | Implementation | Tests |
|---|---|---|---|
| 3.4.1 | KeyGen | `keygen` (keys.cpp); `pybbs.keygen`, `pybbs.generate_secret_key`, `SecretKey.from_key_material`, `SecretKey.generate` | test_keys.py (fixtures, limits, types, libbbs); test_typed.py; test_codec.cpp ("keygen checks every length", "keygen wipes its scratch buffer ...") |
| 3.4.2 | SkToPk | `sk_to_pk`, `pubkey_to_octets` (keys.cpp, codec.cpp); `pybbs.sk_to_pk`, `SecretKey.public_key` | test_keys.py (fixtures, range, lengths, libbbs); test_codec.cpp ("sk_to_pk refuses a zero key") |

## BBS Signatures Interface (3.5)

The Interface's `api_id` is `ciphersuite_id || "H2G_HM2S_"` (`make_api_id`,
ciphersuite.cpp; test_hash_to_curve.py::test_api_id).

| Section | Procedure | Implementation | Tests |
|---|---|---|---|
| 3.5.1 | Sign | `sign` (signature.cpp); `pybbs.sign`, `SecretKey.sign` | test_signatures.py (fixtures with traces, key mismatch, limits, types, libbbs); test_signature.cpp; fuzz_differential |
| 3.5.2 | Verify | `verify` (signature.cpp); `pybbs.verify`, `PublicKey.verify` | test_signatures.py (fixtures, every bit flip, adversarial points and scalars, libbbs); test_signature.cpp; fuzz_verify, fuzz_differential |
| 3.5.3 | ProofGen | `proof_gen` (proof.cpp); `pybbs.proof_gen`, `PublicKey.proof_gen` | test_proofs.py (fixtures byte for byte under the mocked scalars, invalid signatures, indexes, limits, failing random source, libbbs); test_proof.cpp |
| 3.5.4 | ProofVerify | `proof_verify` (proof.cpp); `pybbs.proof_verify`, `PublicKey.proof_verify` | test_proofs.py (fixtures, every bit flip, adversarial points, scalars, lengths and indexes, libbbs); test_proof.cpp; fuzz_proof_verify, fuzz_differential |

## Core operations (3.6)

The draft allows only an Interface to call these, so they are not public in
the Python package.

| Section | Procedure | Implementation | Tests |
|---|---|---|---|
| 3.6.1 | CoreSign | `core_sign` (signature.cpp), with `finish_signature` for the last steps | test_signatures.py::test_signature_trace; test_signature.cpp ("CoreSign refuses SK + e = 0 and A = identity") |
| 3.6.2 | CoreVerify | `core_verify` and `check_signature_pairing` (signature.cpp) | test_signature.cpp ("CoreVerify rejects a signature with A * e = B"); through Verify |
| 3.6.3 | CoreProofGen | `proof_gen_steps` (proof.cpp, internal) | through ProofGen |
| 3.6.4 | CoreProofVerify | the body of `proof_verify` after the size checks, with `check_proof_pairing` (proof.cpp) | through ProofVerify |

## Proof subroutines (3.7)

| Section | Procedure | Implementation | Tests |
|---|---|---|---|
| 3.7.1 | ProofInitRes | `ProofInitResult` (proof.hpp). The indexes and messages stay with the caller. | |
| 3.7.2 | ProofInit | `proof_init`, `blind_signature`, `commit_undisclosed` (proof.cpp, internal) | test_proofs.py::test_proof_trace (Abar, Bbar, D, T1, T2); test_proof.cpp |
| 3.7.3 | ProofFinalize | `proof_finalize`, `respond_undisclosed` (proof.cpp, internal) | test_proofs.py::test_proof_gen_matches_the_fixture |
| 3.7.4 | ProofVerifyInit | `proof_verify_init` (proof.cpp) | test_proofs.py::test_proof_trace (T1, T2); test_proof.cpp ("proof_verify_init checks ...") |
| 3.7.5 | ProofChallengeCalculate | `proof_challenge` (proof.cpp) | test_proofs.py::test_proof_trace (challenge); test_proof.cpp ("proof_challenge checks its inputs") |

## Utility operations (4)

| Section | Procedure | Implementation | Tests |
|---|---|---|---|
| 4.1.1 | create_generators | `create_generators` (generators.cpp); cached per process by `cached_generators` (src/bindings/generator_cache.cpp) | test_hash_to_curve.py (generator fixtures, extending a list, count limit); test_hash.cpp; test_concurrency.py (a cold cache grown from many threads) |
| 4.1.2 | messages_to_scalars | `messages_to_scalars` (hash.cpp) | test_hash_to_curve.py::test_map_message_to_scalar_fixture; test_hash.cpp |
| 4.2.1 | calculate_random_scalars | `random_scalars_from` (proof.cpp) on 48 octets per scalar from `os_random` (src/bindings/os_random.cpp) | test_proofs.py::test_proof_gen_is_randomized, test_proof_gen_raises_when_the_random_source_fails |
| 4.2.2 | hash_to_scalar | `hash_to_scalar` (hash.cpp) | test_hash_to_curve.py::test_hash_to_scalar_fixture; test_hash.cpp |
| 4.2.3 | calculate_domain | `calculate_domain` (signature.cpp) | test_signatures.py::test_signature_trace; test_proofs.py::test_proof_trace; test_signature.cpp |
| 4.2.4 | Multi exponentiation | `g1_msm_vartime` (blst_adapter.cpp), used by ProofVerify only. Sign, Verify and ProofGen add constant-time products one by one (`add_product_ct`). | test_blst_adapter.cpp ("g1_msm_vartime agrees with a sum of single multiplications", 1 to 300 points); test_proofs.py::test_a_proof_over_many_messages |
| 4.2.5.1 | serialize | `Writer` and the `write_*` functions (serialize.cpp), called element by element | test_codec.cpp ("write_uint is I2OSP", "the writer refuses ...") |
| 4.2.5.2 | signature_to_octets | `signature_to_octets` (codec.cpp) | test_codecs.py::test_valid_signatures_round_trip |
| 4.2.5.3 | octets_to_signature | `octets_to_signature` (codec.cpp) | test_codecs.py (bad points, bad scalars, lengths, canonical encodings); fuzz_octets_to_signature |
| 4.2.5.4 | proof_to_octets | `proof_to_octets` (codec.cpp) | test_codecs.py::test_fixture_proofs_round_trip |
| 4.2.5.5 | octets_to_proof | `octets_to_proof`, `proof_undisclosed_count` (codec.cpp) | test_codecs.py (bad points, bad scalars, lengths, size limit); fuzz_octets_to_proof |
| 4.2.5.6 | octets_to_pubkey | `octets_to_pubkey` (codec.cpp); `PublicKey` checks keys with it | test_codecs.py (bad keys, every bit flip, random octets); test_typed.py; fuzz_octets_to_pubkey |

## Ciphersuites (7) and appendices

| Section | Item | Implementation | Tests |
|---|---|---|---|
| 7.2 | Ciphersuite identifiers and parameters | `Ciphersuite` (ciphersuite.hpp, src/pybbs/_ciphersuite.py), sizes in limits.hpp | test_hash.cpp ("ciphersuite identifiers and the api_id"); test_limits.py |
| 7.2.1, 7.2.2 | P1 | `compute_p1` computes it from the seed, `fixed_point_p1` holds the printed value, and the self-test compares the two | test_hash_to_curve.py::test_p1_fixture; test_hash.cpp ("P1 is the point its definition gives"); test_selftest.cpp |
| 7.2.2 | hash_to_curve with SHA-256 | `hash_to_curve_g1` on blst, suite BLS12381G1_XMD:SHA-256_SSWU_RO_ of RFC 9380 section 8.8.1 | test_hash_to_curve.py::test_rfc9380_hash_to_curve_vectors |
| A.1 | hash_to_curve with SHAKE-256 | `hash_to_g1_xof_shake256` (hash.cpp): `expand_message_xof` with our SHAKE-256 (keccak.cpp), then blst's map | through the SHAKE-256 generator and fixture tests |
| RFC 9380 5.3 | expand_message_xmd and expand_message_xof | `expand_message` (hash.cpp) | test_expand_message.py (RFC 9380 appendix K, references, limits); fuzz_expand_message |
| FIPS 202 | SHAKE-256 | `Shake256` (keccak.cpp) | test_shake256.py (NIST ACVP vectors, hashlib); test_keccak.cpp |
| B.2 | Point encoding | `g1_to_bytes`, `g1_from_bytes`, `g2_to_bytes`, `g2_from_bytes` (blst_adapter.cpp), with the subgroup check blst's decoder leaves out | test_blst_adapter.cpp; test_codecs.py |
| 8.1 | Mocked random scalars | `seeded_random_scalars` and `use_seeded_random` (src/bindings/test_hooks.cpp, test builds only) | test_hash_to_curve.py::test_mocked_random_scalars_fixture; test_proofs.py::test_proof_trace; test_package.py::test_test_hooks_exist_exactly_in_development_builds |

## Where pybbs differs from the text

- hash_to_scalar can return zero with probability about 2^-255. The draft's
  text promises a value from 1 to r - 1 but its procedure does not check.
  pybbs checks and reports an internal error.
- The draft's octets_to_proof checks the proof length at the end. pybbs
  checks that the length is 272 + 32 * U and that U is within the message
  limit first, then decodes.
- The draft's hash_to_scalar says the DST "MUST be less than 255 octets"
  but aborts only above 255. RFC 9380 accepts 255, and so does pybbs.
- KeyGen's `key_dst` defaults to `ciphersuite_id || "KEYGEN_DST_"`, as the
  draft says. The draft's key pair fixtures use `api_id || "KEYGEN_DST_"`
  instead, and test_keys.py passes that tag explicitly.
