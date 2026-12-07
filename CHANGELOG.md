# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

## [1.0.0] - 2026-12-07

### Added

- KeyGen, SkToPk, Sign, Verify, ProofGen and ProofVerify of
  draft-irtf-cfrg-bbs-signatures-15, for the BLS12-381-SHA-256 and
  BLS12-381-SHAKE-256 ciphersuites.
- Functions on bytes named after the draft's operations, and the typed
  `SecretKey` and `PublicKey`, which carry their ciphersuite.
- `generate_secret_key` and `SecretKey.generate`, which draw key material
  from the operating system.
- Limits, checked before any work is done: at most 65,535 messages, 16 MiB
  per message, header and presentation header, and 256 MiB of messages in
  total.
- Known-answer self-tests that run when the package is imported. pybbs
  refuses to load if one fails.
- Support for the free-threaded build of CPython. The native functions
  release the GIL.
- Wheels for Linux (glibc and musl, x86-64 and AArch64), macOS (Apple
  silicon and Intel) and Windows (x64 and ARM64): one for CPython 3.11, one
  abi3 wheel for 3.12 and newer, and one each for the free-threaded 3.14 and
  3.15. On x86-64, blst chooses its ADX code at run time, so the wheels also
  run on CPUs without ADX.

[1.0.0]: https://github.com/Zikithezikit/pybbs/releases/tag/v1.0.0
