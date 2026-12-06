#!/usr/bin/env bash
# Measure the line coverage of the C++ core over the C++ unit tests and the
# Python test suite, and fail below 95%.
#
#   scripts/coverage.sh [pytest arguments]
#
# Needs GCC and gcovr. Installs an instrumented module into the active
# virtualenv: reinstall the normal build afterwards, as scripts/check.sh does.
# docs/coverage.md explains the lines that stay uncovered.
set -euo pipefail

cd "$(dirname "$0")/.."

export CC="${CC:-gcc}" CXX="${CXX:-g++}"
BUILD_DIR="build/coverage"
JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"

python scripts/fetch_vectors.py
find build -name '*.gcda' -path 'build/coverage*' -delete 2>/dev/null || true

cmake -S . -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DPYBBS_BUILD_TESTS=ON -DPYBBS_TEST_HOOKS=ON -DPYBBS_COVERAGE=ON
cmake --build "$BUILD_DIR" --parallel "$JOBS"
ctest --test-dir "$BUILD_DIR" --output-on-failure

python -m pip install --no-build-isolation --no-deps --force-reinstall \
  --config-settings=cmake.build-type=Debug \
  --config-settings=cmake.define.PYBBS_TEST_HOOKS=ON \
  --config-settings=cmake.define.PYBBS_COVERAGE=ON \
  --config-settings=build-dir="$BUILD_DIR-python" .
python -m pytest -p no:cacheprovider -q "$@"

gcovr --root . --filter 'src/core/' --exclude-throw-branches \
  --txt --txt-summary --fail-under-line 95 \
  "$BUILD_DIR" "$BUILD_DIR-python"
