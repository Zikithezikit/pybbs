# Test coverage of the C++ core

`scripts/coverage.sh` measures the line coverage of `src/core` over the C++
unit tests, the fault tests and the Python test suite, and fails below 95%.
It is 97.4% at the time of writing, 1383 of 1420 lines. The Python package
has 100% line and branch coverage, which `scripts/check.sh` enforces.

## How the tests reach the error paths

Every function in the core checks its own inputs, even when its caller has
checked them already (rule 7 of [CODING_STANDARD.md](../CODING_STANDARD.md)).
Most error paths therefore sit behind a check that a valid call never fails.
Three kinds of test reach them:

- Direct calls with arguments the public API would refuse: an unknown
  ciphersuite value, a point that is not on the curve, a zero scalar, a tag
  of more than 255 octets, too many messages, a message over the limit.
- Every scratch size that is too small, for `calculate_domain` and
  `proof_challenge`, which check for room as they write.
- Fault tests (`tests/cpp/test_faults.cpp`). Every check of a secret scalar
  or point goes through `declassify` (`src/core/declassify.hpp`). The fault
  tests link a version that makes one chosen check fail, then run KeyGen,
  SkToPk, Sign, Verify, ProofGen, ProofVerify and the self-test once for
  each check they make. Every run has to fail, and Sign and ProofGen have to
  leave all-zero output. This found that Sign could leave half a signature
  in its output buffer when the last step failed; it now wipes it.

## The lines that stay uncovered

Each remaining line returns an error that no input can cause.

| Function | Condition | Why no test reaches it |
|---|---|---|
| `hash_to_g1_xmd_sha256`, `g1_from_uniform_bytes`, `hash_to_g1_xof_shake256`, `next_generator` | Hashing to the curve gives the identity | The map gives the identity only for a few field elements. An input that hashes to one is a preimage of SHA-256 or SHAKE-256. |
| `g1_generator`, `g2_generator`, and the callers `sk_to_pk`, `check_signature_pairing`, `check_proof_pairing`, `make_pairing_inputs` | blst returns a null generator | blst returns the address of a constant. |
| `make_api_id`, `default_key_dst` | The ciphersuite identifier does not fit in a tag | The identifiers are 35 and 37 octets. |
| `signature_scalar` | The hash_to_scalar tag does not fit | `calculate_domain` builds the same tag from the same `api_id` first. |
| `read_scalar`, `read_g1`, `octets_to_proof` | The input ends early or has octets left over | The decoders check the full length before they read. |
| `derive_key` | The input of the hash does not fit in the scratch buffer | `keygen` checks the scratch size first. |
| `expand_message_xof` | `shake256_absorb` fails | Absorbing fails only after squeezing has started or for an input over the hash limit, which `expand_message` checks first. |
| `hash_to_g1_xof_shake256` | `expand_message_xof` fails | `hash_to_curve_g1` checks the tag and the message length first. |
| `next_generator` | The list is full, or `expand_message` fails | `generate` checks the count first. The tags are fixed and valid. |
| `check_gen_sizes` | `proof_size` fails | It fails only for more than 65,535 undisclosed messages, and the message count is already bounded. |
| `random_scalars_from`, `copy_disclosed`, and the caller `proof_gen_steps` | Sizes or indexes do not match | `proof_gen` checks them in `check_gen_sizes` first. |
| `self_test_shake256`, `self_test_p1`, `run_self_test` | A known answer is wrong, or squeezing a fresh state fails | Only a broken build gets there. |
| `self_test_p1` | `g1_equal` fails | Both points come from successful decodes, so neither is the identity. |
