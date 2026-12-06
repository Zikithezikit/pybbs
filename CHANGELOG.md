# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- KeyGen, SkToPk, Sign, Verify, ProofGen and ProofVerify of
  draft-irtf-cfrg-bbs-signatures-15, for the BLS12-381-SHA-256 and
  BLS12-381-SHAKE-256 ciphersuites.
- Functions on bytes named after the draft's operations, and the typed
  `SecretKey` and `PublicKey`, which carry their ciphersuite.
- `generate_secret_key` and `SecretKey.generate`, which draw key material
  from the operating system.
- Limits on message count, message and header sizes and total input, checked
  before any work is done.
- Known-answer self-tests that run when the package is imported.
- Support for the free-threaded build of CPython. The native functions
  release the GIL.
