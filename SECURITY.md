# Security policy

pybbs is cryptographic code. Please treat a possible weakness in it
accordingly.

## Supported versions

The latest 1.x release gets security fixes. Older releases do not.

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Use GitHub's private
vulnerability reporting:

> <https://github.com/Zikithezikit/pybbs/security/advisories/new>

It is also reachable from the repository's Security tab, under "Report a
vulnerability".

What helps:

- A description of the weakness and what you think its impact is.
- The affected version or commit, and the ciphersuite involved.
- A minimal reproduction with freshly generated keys. Please do not paste
  real key material, signatures over private data or undisclosed messages.
- For a timing finding: how you showed or estimated the leak (code path,
  compiler and version, measurement setup).

## Response

This is an independently maintained, unfunded project. Reports are
acknowledged on a best-effort basis, usually within a few days. Disclosure is
coordinated: you are kept informed, credited in the advisory if you wish, and
the advisory is published when a fix is released.

## Threat model

BBS has three parties. The signer holds the secret key. The holder keeps
signatures and makes proofs from them. The verifier checks signatures or
proofs.

Public keys, signatures and proofs that come from someone else are decoded
with every check the draft requires: canonical encodings, points on the
curve and in the right subgroup, no identity point, scalars in range.
Anything else is refused before the procedure runs. Malformed input makes
`verify` and `proof_verify` return `False` and the other functions raise
`InvalidInputError`; it never crashes the process. The decoders, Verify and
ProofVerify are fuzzed, and compared with libbbs in a differential fuzz
harness ([docs/interop.md](docs/interop.md)). The sizes of a call are capped
(see "Cost at the limits" below).

The secret data is the secret key and everything derived from it, the
random scalars of a proof, the undisclosed messages, and the signature
inside ProofGen. KeyGen, SkToPk, Sign, Verify and ProofGen do not branch on
it and do not use it to index memory, so their timing does not depend on
it.

Before a call returns, the native code wipes every buffer that held secret
data.

pybbs does not protect against:

- power, electromagnetic or fault attacks on the hardware;
- anyone who can read the process's memory while a call runs, or who
  controls the machine;
- the copies that Python makes of `bytes` objects (see "Zeroization");
- loss or theft of keys. pybbs returns keys as bytes, and keeping them is up
  to the caller;
- correlation through anything other than the proof value (see "Privacy");
- a quantum computer that can compute discrete logarithms. It could recover
  a secret key from its public key and forge signatures. The draft notes
  that proofs would still hide the undisclosed messages (section 6.10).

## Side channels

The draft says implementations MUST protect against side channels (section
6.4). pybbs uses blst's constant-time operations for everything that
touches secret data: scalar multiplication over a fixed 255 bits, whatever
the bit length of the scalar, constant-time inversion and constant-time
field arithmetic. Verify is constant-time as well, because a
holder runs it on messages they may never disclose, and ProofGen runs it on
the signature. Only ProofVerify, whose inputs are all public, uses blst's
faster variable-time multi-scalar multiplication.

Some checks look at secret values: whether a derived key is zero, whether
SK + e is zero, whether a point is the identity. Each such check branches on
its one-bit result, which only decides whether the call fails. The caller
learns that anyway. In the C++ core these checks pass through `declassify`
(`src/core/declassify.hpp`).

The constant-time test (`tests/ctime`) runs KeyGen, SkToPk, Sign, Verify and
ProofGen under valgrind memcheck with every secret marked as undefined
memory. A branch or a memory index that depends on a secret is reported as
an error. CI runs it on Linux x86-64 with GCC and with Clang. A few branches
inside blst remain, on values that are the same for every valid input, such
as the check that a scalar is below r. `tests/ctime/blst.supp` lists each of
them with the reason. Builds with MSVC or Apple Clang, and builds for arm64,
come from the same source but are not tested this way.

Timing still reveals some things:

- Lengths and counts. Hashing takes longer for longer inputs, so someone
  who can time a call can learn the number of messages and the length of
  each one, including the undisclosed messages in ProofGen and Verify, and
  the lengths of the header and the presentation header.
- The disclosed indexes in ProofGen, which the proof reveals anyway.
- Whether a message count is new to the process. pybbs computes the
  generators for a count once and keeps them, so a call with more messages
  than any call before it is slower.
- Whether a call failed, since a failing call stops early.

## Randomness

ProofGen needs U + 5 random scalars, where U is the number of undisclosed
messages. pybbs takes 48 bytes from the operating system for each one and
reduces them modulo r, as the draft's `calculate_random_scalars` does. The
source is `getrandom` on Linux, `getentropy` on macOS and the BSDs, and
`BCryptGenRandom` on Windows. If the call fails, ProofGen raises
`RandomnessError` and produces nothing. There is no fallback.

`generate_secret_key` and `SecretKey.generate` use 32 bytes from the same
source as the key material for KeyGen. If you call `keygen` yourself, the
key material must be secret and impossible to guess (draft section 6.8).
pybbs checks that it is at least 32 bytes long but cannot check its entropy.

The draft's fixtures use fixed "mocked" random scalars. The code that
supplies them is compiled only with the CMake option `PYBBS_TEST_HOOKS`,
which is off by default and never set for wheels. A test checks that a
release build does not contain it.

## Zeroization

The native code wipes secret keys, message scalars, random scalars, hash
states and scratch buffers that held secret data before each call returns,
whether it succeeds or fails. The wipe writes through a `volatile` pointer
so that the compiler cannot remove it.

What is not wiped:

- Python `bytes` objects, which are immutable and cannot be cleared. This
  includes a secret key passed as `bytes`, the signature held for proofs,
  and the undisclosed messages. Pass secret keys and key material as a
  `bytearray` if you want to clear them after the call. `SecretKey` keeps
  its key in a `bytearray` and zeroes it when the object is collected.
- Copies made elsewhere. Python may have copied a value while building it,
  the operating system may write memory to swap, and a core dump contains
  it.
- Values the compiler keeps in registers, or spills to the stack inside blst
  or pybbs.

## Privacy

A BBS proof is unlinkable: verifiers, alone or together with the signer,
cannot tell which signature it came from. That covers the proof value only.
The draft's privacy considerations (section 5) list what else can link a
holder's presentations. pybbs cannot enforce any of it; it is up to the
application.

- The header is revealed with every proof. The signer must use a
  low-entropy header that many holders share, such as an application
  identifier, never a random or per-holder value.
- The presentation header is chosen by the holder. A random value is
  fine if it is used only once. It should not contain identifying data.
- The size of a proof reveals the total number of signed messages, and the
  proof reveals the disclosed indexes. Signers should pad message lists to a
  common length and keep the order of messages fixed.
- A signer key used for only a few holders identifies them.
- Disclosed messages of high entropy, such as names or ID numbers, link
  every proof that discloses them.

ProofGen verifies the signature before it builds a proof, which the draft
requires for unlinkability. Verifiers should put a fresh nonce in the
presentation header to stop replays (section 6.5).

## Hardening of the build

The native module is built with `_FORTIFY_SOURCE=3`, the stack protector,
stack clash protection, control-flow protection where the compiler has it,
and full RELRO. MSVC builds use `/GS`, `/sdl`, `/guard:cf`, `/DYNAMICBASE` and
`/NXCOMPAT`. On import, pybbs runs known-answer self-tests and refuses to
load if one fails.

The build and test tools are pinned by hash, blst by release and commit, and
the GitHub Actions by commit. A daily workflow runs zizmor over the
workflows and pip-audit over the locked tools.

Releases are built by GitHub Actions from a tag and uploaded to PyPI with
Trusted Publishing, so no upload token is stored anywhere. Every file on the
GitHub release has a build provenance attestation, and every file on PyPI a
PEP 740 attestation. To check a downloaded file against the first, or a file
on PyPI against the second:

```sh
gh attestation verify pybbs-1.0.0.tar.gz --repo Zikithezikit/pybbs
pypi-attestations verify pypi --repository https://github.com/Zikithezikit/pybbs pypi:pybbs-1.0.0.tar.gz
```

## Cost at the limits

pybbs refuses a call over its limits before it does any work: at most
65,535 messages, 16 MiB per message, header and presentation header, and
256 MiB of messages in total. For `proof_verify` the message count follows
from the length of the proof, which is checked first. A verifier that
takes inputs from strangers should set tighter limits of its own, sized to
its application, before it calls pybbs.

These are single calls at the limits, measured with
`python scripts/benchmark.py --caps` on an Intel Core i7-7700 at 3.60 GHz
with CPython 3.14.4 (see [docs/performance.md](docs/performance.md) for the
machine):

| Call | Seconds |
|---|---:|
| Sign, 65,535 one-byte messages, first call in the process | 8.81 |
| Sign, 65,535 one-byte messages | 5.18 |
| Verify, 65,535 one-byte messages | 5.12 |
| ProofGen, 65,535 messages, none disclosed | 10.18 |
| ProofVerify, 65,535 undisclosed messages (a 2,097,392-byte proof) | 0.54 |
| Verify, 16 messages of 16 MiB (256 MiB in total) | 0.72 |

The first call in a process that needs the generators for 65,535 messages
spends about 3.6 seconds computing them (the difference between the first
two rows). pybbs keeps them for the life of the process: 96 bytes each,
6 MiB per ciphersuite at the limit. So the first `proof_verify` of a
2 MiB proof costs about 4 seconds and 6 MiB that stays allocated. Each call
runs on one core and releases the GIL, so calls from other threads go on in
parallel.
