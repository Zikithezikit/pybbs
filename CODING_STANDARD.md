# Coding standard

pybbs follows the ten rules of Gerard Holzmann's "The Power of 10: Rules for
Developing Safety-Critical Code" (NASA/JPL, 2006). The rules were written for
C. This file says what each one means for the three layers of pybbs and how
it is enforced:

- the **core** in `src/core` (C++20, no exceptions, no RTTI, no allocation),
- the **binding** in `src/bindings` (C++20 with nanobind),
- the **Python** package in `src/pybbs`, and the scripts in `scripts` and
  `tools`.

Vendored code in `extern/` keeps its upstream style and flags and is outside
this standard.

`scripts/check.sh` runs every check named here. CI runs the same script.

## The rules

### 1. Simple control flow

No `goto`, `setjmp`, `longjmp` or recursion, in any layer. The core has no
exceptions: it is compiled with `-fno-exceptions` (`/EHs-c-` with MSVC) and
reports through the `Status` enum.

| Layer | Enforced by |
|---|---|
| Core, binding | clang-tidy `misc-no-recursion` and `cppcoreguidelines-avoid-goto`; `tools/check_power_of_ten.py` rejects `goto`, `setjmp`, `longjmp`, and `throw`/`try`/`catch` in the core; the compiler flag |
| Python | `tools/check_power_of_ten.py` builds the call graph of each module and rejects cycles |

### 2. Fixed loop bounds

Every loop runs over a span or range whose length was checked against a
constant in `src/core/limits.hpp` before the loop starts. The core has no
`while` and no `do`. Python code has no `while`.

| Layer | Enforced by |
|---|---|
| Core | `tools/check_power_of_ten.py` rejects `while` and `do`; unit tests cover each limit |
| Binding | review; the binding checks sizes against the same constants before it allocates or loops |
| Python | `tools/check_power_of_ten.py` rejects `while` |

### 3. No dynamic allocation after initialization

The core never allocates. It has no `new`, `malloc`, `std::vector`,
`std::string` or any other owning container, and works in buffers its caller
passes in. The binding allocates at the start of a call, with sizes computed
from counts it has already validated against the limits. Nothing allocates
in the middle of a computation.

| Layer | Enforced by |
|---|---|
| Core | `tools/check_power_of_ten.py` rejects allocating expressions, containers and their headers |
| Binding | review; see deviation D-01 |
| Python | not applicable to a garbage-collected language; see deviation D-01 |

### 4. No function longer than 60 lines

Counted from the first line of the signature to the closing brace, or over
the whole `def` in Python.

| Layer | Enforced by |
|---|---|
| Core, binding | clang-tidy `readability-function-size` (60 lines) and `tools/check_power_of_ten.py` |
| Python | `tools/check_power_of_ten.py` |

### 5. At least two assertions per function, on average

An assertion here is an always-on check without side effects that stops the
function when it fails. In the core it returns an error `Status`. In Python
it raises a typed exception. `<cassert>` and Python's `assert` are forbidden
for this, because `NDEBUG` and `-O` remove them.

| Layer | Enforced by |
|---|---|
| Core | `tools/check_power_of_ten.py` counts error returns and status checks per function, prints the density and fails below 2.0; it rejects `assert(` and `<cassert>` |
| Binding | the same count is printed for information |
| Python | `tools/check_power_of_ten.py` counts `raise` statements and calls to `check_*` helpers, fails below 2.0 and rejects `assert` |

### 6. Smallest possible scope

Variables are declared where they are first used and are `const` unless they
change. There is no mutable global state.

| Layer | Enforced by |
|---|---|
| Core, binding | clang-tidy `misc-const-correctness`, `cppcoreguidelines-avoid-non-const-global-variables`, `cppcoreguidelines-init-variables` |
| Python | ruff `PLW0603` (no `global` statement) and review |

### 7. Check every return value, validate every parameter

Every core function that can fail is `[[nodiscard]]` and returns `Status`. A
caller that drops the result does not compile. Every result of a blst
function that has one is checked. Every function validates its parameters,
even when its only caller has validated them already.

A few internal helpers cannot fail and return nothing or a plain value: the
steps of the Keccak permutation, which work on a fixed-size state, and
`secure_wipe`. They take no lengths or indexes from outside the core.

| Layer | Enforced by |
|---|---|
| Core, binding | `[[nodiscard]]` with `-Werror`; clang-tidy `bugprone-unused-return-value` and `cert-err33-c`; cppcheck |
| Python | `mypy --strict`; a negative test for each validation branch |

### 8. Limited use of the preprocessor

Only `#include` and `#pragma once`. No macros of our own, no token pasting,
no variadic macros. Conditional compilation is allowed only in the files
that wrap a platform primitive. `tools/check_power_of_ten.py` holds that
list of files with the reason for each.

Where a test needs the core to behave differently, the variant is chosen at
link time instead. `src/core/declassify.cpp` is the shipped version of
`declassify`; the constant-time test links `tests/ctime/declassify_valgrind.cpp`
and the fault tests link `tests/cpp/declassify_faults.cpp` with the same
object files (`pybbs_core_with` in `src/core/CMakeLists.txt`).

| Layer | Enforced by |
|---|---|
| Core, binding | `tools/check_power_of_ten.py` checks every preprocessor line |

### 9. Restricted use of pointers

No pointer arithmetic: buffers are `std::span` and `std::array`. At most one
level of dereference. No function pointers, no pointers to members and no
virtual functions. The ciphersuite is selected with an enum and a `switch`.

| Layer | Enforced by |
|---|---|
| Core, binding | clang-tidy `cppcoreguidelines-pro-bounds-pointer-arithmetic` and `cppcoreguidelines-pro-type-*`; `tools/check_power_of_ten.py` rejects `virtual`, function pointer declarators and pointers to members |

### 10. All warnings on, zero warnings

From the first commit:

- GCC and Clang: `-Wall -Wextra -Wpedantic -Werror -Wconversion
  -Wsign-conversion -Wshadow -Wold-style-cast -Wcast-qual -Wformat=2
  -Wnull-dereference -Wimplicit-fallthrough -Wundef`.
- MSVC: `/W4 /WX /permissive-`.
- Zero findings from clang-tidy (configuration in `.clang-tidy`, every
  enabled check is an error), cppcheck, CodeQL, ruff (all rules, each ignore
  justified in `pyproject.toml`), `mypy --strict` and `pytest -W error`.

A check is never switched off to make a build pass. Disabling one needs a
reason in the configuration file next to it.

## Deviations register

Every place where the code does not follow a rule literally is listed here.
A deviation that is not in this table is a bug.

| ID | Rule | Where | What and why | Mitigation |
|---|---|---|---|---|
| D-01 | 3 | `src/bindings`, `src/pybbs` | CPython and nanobind allocate Python objects (arguments, results, exceptions). A Python extension cannot avoid this. | The binding's own buffers are allocated once, at the start of a call, from validated sizes. The core never allocates. |
| D-02 | 1 | `src/bindings` | The binding throws C++ exceptions, because that is how nanobind raises Python errors. | Exceptions are thrown only after the core has returned. No exception passes through core code, which is compiled without them. |
| D-03 | 7 | `src/bindings` | Functions exposed to Python return a value or raise, instead of returning `Status`. | Each one converts a `Status` with `raise_for_status` and has no other way to report. |
| D-04 | 8 | `src/bindings/module.cpp` | `NB_MODULE` is a function-like macro from nanobind. A CPython extension needs its init function declared this way. | It is used once. |
| D-05 | 9 | `src/core/blst_adapter.cpp` | blst is a C library. Its functions take raw pointers, and the multi-pairing takes arrays of pointers. | All calls into blst are in this one file. The arrays are `std::array` objects built next to the call from references the caller passed in. |
| D-06 | 8 | `tests/cpp` | doctest is macro based. | Test code only. Nothing in `src/` includes it. |
| D-07 | 6 | `src/bindings/random_source_hooked.cpp` | Function-local statics hold the test state of the random source: a `std::atomic<bool>` that makes requests for random octets fail, so that tests can reach the error path of the OS generator, and a mutex-guarded seed that replaces the OS octets with `expand_message` output, so that ProofGen can be checked byte for byte against the fixtures. | The file is compiled only when `PYBBS_TEST_HOOKS` is on. A release build links `random_source.cpp`, which has no state, and a test checks that the release module has no test hooks. |
| D-08 | 9, 3, 6 | `fuzz` | libFuzzer calls `LLVMFuzzerTestOneInput` with a pointer and a length, and the structured harnesses size `std::vector`s from the input. The generators of the structured harnesses are function-local statics, computed once per process. | Test code only. The pointer is turned into a `std::span` in one place, `fuzz/fuzz_input.hpp`. |
| D-09 | 3, 6 | `src/bindings/generator_cache.cpp` | The generators of each ciphersuite are cached for the life of the process, behind a mutex, and the cache grows to the longest list a call asked for. Computing them costs one hash-to-curve each, which would otherwise dominate Sign and Verify. | The cache holds only public values. A list is never changed after it is published: a longer one replaces it, and a caller keeps its own `shared_ptr`. The size is bounded by `max_generators`, about 6 MiB per ciphersuite. The cache object is never destroyed, so a thread still running at exit cannot see it torn down. |

When a later change adds a deviation, it adds the row in the same commit.
