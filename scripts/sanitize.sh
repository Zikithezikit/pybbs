#!/usr/bin/env bash
# Run the Python test suite against a build of the extension with
# AddressSanitizer, UBSan and leak checking. Any report fails the run.
#
#   scripts/sanitize.sh [pytest arguments]
#
# Installs the sanitized module into the active virtualenv: reinstall the
# normal build afterwards, as scripts/check.sh does. Needs clang. CXX and CC
# are used when set, otherwise the newest clang found.
set -euo pipefail

cd "$(dirname "$0")/.."

# shellcheck source=scripts/use_clang.sh
. scripts/use_clang.sh

python scripts/fetch_vectors.py
python -m pip install --no-build-isolation --no-deps --force-reinstall \
  --config-settings=cmake.define.PYBBS_TEST_HOOKS=ON \
  --config-settings=cmake.define.PYBBS_SANITIZE=address,undefined \
  --config-settings=build-dir=build/sanitize .

# CPython is not built with the sanitizers, so their runtime has to be loaded
# first. Python's own allocator hides leaks from LeakSanitizer; with
# PYTHONMALLOC=malloc every allocation goes through it.
# Clang ships it under one of two names, depending on how it was built.
runtime="$("$CC" -print-file-name="libclang_rt.asan-$(uname -m).so")"
if [ ! -f "$runtime" ]; then
  runtime="$("$CC" -print-file-name=libclang_rt.asan.so)"
fi
if [ ! -f "$runtime" ]; then
  echo "scripts/sanitize.sh: $CC has no shared AddressSanitizer runtime" >&2
  exit 1
fi
env LD_PRELOAD="$runtime" PYTHONMALLOC=malloc \
  ASAN_OPTIONS=detect_leaks=1:strict_string_checks=1:check_initialization_order=1 \
  UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  python -m pytest -p no:cacheprovider "$@"
