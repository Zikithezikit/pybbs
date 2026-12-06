# Contributing to pybbs

pybbs implements BBS signatures (draft-irtf-cfrg-bbs-signatures) for Python.
The cryptography is in a C++20 core built on blst, exposed through nanobind.
People will use it to protect credentials, so a passing test is necessary but
not enough: code that is correct but leaks secrets through timing is a
vulnerability.

## Development setup

You need a C and C++20 compiler, CMake 3.26 or newer and Python 3.11 or
newer. The other tools are pinned Python packages.

```bash
git clone https://github.com/Zikithezikit/pybbs
cd pybbs
python -m venv .venv
. .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
scripts/check.sh
```

`scripts/check.sh` is the gate for every commit. It fetches and verifies the
test vectors, builds with warnings as errors, runs the C++ unit tests,
clang-format, clang-tidy, cppcheck, the coding standard check, ruff, mypy,
and the Python tests against a build with test hooks enabled. CI runs the
same script, and the tests on Linux, macOS and Windows.

CI also runs these, which take longer or need other tools:

| Script | What it checks | Needs |
|---|---|---|
| `scripts/sanitize.sh` | The Python tests against a module built with ASan, UBSan and leak checking | clang |
| `scripts/coverage.sh` | Line coverage of the C++ core, at least 95% ([docs/coverage.md](docs/coverage.md)) | GCC, gcovr |
| `scripts/ctime.sh` | KeyGen, Sign, Verify and ProofGen under valgrind with every secret marked undefined | valgrind |
| `scripts/fuzz.sh [seconds]` | The libFuzzer harnesses, 60 seconds each by default | clang |

`sanitize.sh` and `coverage.sh` install a special build into the active
virtualenv, so run `scripts/check.sh` afterwards to get the normal one back.

## Layout

| Path | Contents |
|---|---|
| `src/core` | The C++ core. No exceptions, no allocation, no blst calls outside `blst_adapter.cpp`. |
| `src/bindings` | The nanobind module `pybbs._native`. The only code that touches Python objects. |
| `src/pybbs` | The public Python API. |
| `extern/blst` | blst, vendored unmodified at the release named in `extern/blst.json`. |
| `tests` | pytest suite; `tests/cpp` holds the C++ unit and fault tests, `tests/ctime` the constant-time test. |
| `tools/check_power_of_ten.py` | Checks for the coding standard. |

## Rules

The full rules are in [CODING_STANDARD.md](CODING_STANDARD.md). The ones
that matter most in review:

- **Follow the specification, not memory.** Before you write or review an
  operation, read it in the draft and cite the section in a comment. Where
  the draft and RFC 9380 or FIPS 202 are involved, cite those.
- **Never weaken a test to make it pass.** Do not loosen an assertion,
  regenerate an expected value from the code under test, or skip a fixture.
  If a fixture fails, compare its trace values to find the step that is
  wrong.
- **Secrets.** Anything derived from a secret key, a random scalar, an
  undisclosed message or the signature inside ProofGen is secret. No
  branches, table lookups or early exits on secret data. Secret scalar
  multiplications run over all 255 bits. Secret intermediates are wiped on
  every path out of a function. Compare secrets in constant time. A branch
  on the result of a validity check of a secret goes through `declassify`
  (`src/core/declassify.hpp`); `scripts/ctime.sh` reports any other branch.
- **Validate before you compute.** Lengths, limits and indexes are checked
  before any hashing or group operation, and again at each layer boundary.
- **Randomness** comes from the operating system. A failure is an error;
  there is no fallback.
- **No new runtime dependencies.**
- **Do not edit `extern/blst`.** To move to a new blst release, change the
  pin in `extern/blst.json`, run `scripts/vendor_blst.py` and commit the
  result on its own, with the review of what changed upstream.
- **Do not copy code from other BBS implementations.** They are for reading
  and for comparing outputs in tests.

## Branches, commits and pull requests

Development happens on `dev`. `main` holds releases.

- Branch from `dev` as `<type>/<issue>-<short-name>`, for example
  `fix/42-proof-length-check`, and open the pull request against `dev`.
- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`,
  `fix:`, `security:`, `test:`, `docs:`, `ci:`, `build:`.
- Every commit must pass `scripts/check.sh` on its own. To check a whole
  branch: `git rebase --exec scripts/check.sh dev`.
- Fix a problem in the commit that introduced it (`git commit --fixup`, then
  `git rebase -i --autosquash dev`) instead of adding a follow-up commit.
- Keep refactors separate from behavior changes.
- Add a line under "Unreleased" in `CHANGELOG.md` for anything a user can
  notice.

## Test vectors

External vectors are never committed. `scripts/fetch_vectors.py` downloads
them from a pinned commit and checks each file against the SHA-256 in
`tests/vectors/manifest.json`. A missing or changed file fails the run. Do
not change a pin or a hash without saying why in the commit message.

## Security issues

Do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting, as described in [SECURITY.md](SECURITY.md).

## License

pybbs is licensed under MIT OR Apache-2.0, at the user's option. Unless you
say otherwise, a contribution you submit is licensed the same way, without
extra terms.
