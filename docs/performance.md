# Performance

Measured with `scripts/benchmark.py` on 2026-12-06. The numbers are from one
machine and only show how the libraries compare. Run the script on your own
hardware for numbers you can plan with.

## Machine

- Intel Core i7-7700 at 3.60 GHz (4 cores, 8 threads), turbo on, Linux
  `intel_pstate` driver with the `powersave` governor. Nothing else was
  running.
- Linux 7.0.0, glibc 2.43, CPython 3.14.4 (the build with the GIL).
- pybbs 1.0.0.dev0 at commit `1c67d52`, built with `pip install .` (CMake
  Release, GCC 15.2, `-O3`).
- libbbs at commit `a584c13`, built from the same tree with CMake Release,
  GCC 15.2 and `-O3`, against the same blst, and called through the ctypes
  wrapper of the tests (`tests/libbbs_oracle.py`).
- ursa-bbs-signatures 1.0.1 from PyPI, the manylinux x86-64 wheel with its
  prebuilt native library.

## Method

Each operation runs on the same random 32-byte messages, with every other
message disclosed, a 16-byte header and a 16-byte presentation header. Each
cell is the median of the calls made in 2 seconds, after one call to warm
up. Two runs gave the same numbers to within 2%.

```
python scripts/benchmark.py --seconds 2
```

## Results

Median time per call, in milliseconds, for BLS12-381-SHA-256.

| Library | Messages | Sign | Verify | ProofGen | ProofVerify |
|---|---:|---:|---:|---:|---:|
| pybbs | 1 | 0.45 | 1.17 | 1.72 | 1.43 |
| libbbs | 1 | 0.41 | 1.24 | 1.03 | 1.66 |
| ursa-bbs-signatures | 1 | 3.09 | 6.25 | 7.64 | 6.14 |
| pybbs | 10 | 1.16 | 1.87 | 2.80 | 1.73 |
| libbbs | 10 | 1.65 | 2.48 | 2.65 | 2.90 |
| ursa-bbs-signatures | 10 | 6.23 | 9.37 | 11.51 | 8.90 |
| pybbs | 100 | 8.14 | 8.84 | 13.24 | 3.63 |
| libbbs | 100 | 13.92 | 14.76 | 18.49 | 15.13 |
| ursa-bbs-signatures | 100 | 33.28 | 37.48 | 44.16 | 33.82 |

## What the numbers include

- pybbs computes the generators for a message count once per process and
  keeps them, so its numbers are for a warm cache. libbbs and ursa compute
  them on every call. From the measurements in SECURITY.md that is about
  55 microseconds per generator, or 5.6 ms per call at 100 messages.
- pybbs's ProofGen verifies the signature before it builds the proof, as the
  draft requires, which costs about as much as a call to Verify. libbbs
  leaves that check to the caller.
- pybbs's ProofVerify uses blst's variable-time multi-scalar
  multiplication, because all its inputs are public. libbbs multiplies each
  term on its own. Everything else in pybbs is constant-time with respect to
  secret data.
- ursa-bbs-signatures implements an older version of BBS with a different
  encoding and no header, so only its timings compare.

SECURITY.md has the cost of single calls at the limits.
