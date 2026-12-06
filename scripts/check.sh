#!/usr/bin/env bash
# The gate every commit must pass. Run it from the virtualenv that holds
# requirements-dev.txt:
#
#   python -m venv .venv && . .venv/bin/activate
#   pip install --require-hashes -r requirements-dev.txt
#   scripts/check.sh
#
# To check every commit of a branch: git rebase --exec scripts/check.sh dev
set -euo pipefail

cd "$(dirname "$0")/.."

BUILD_DIR=build/dev
JOBS=$(python -c 'import os; print(os.cpu_count() or 1)')

step() { printf '\n== %s\n' "$1"; }

# Tracked files and new files that are not ignored, so that a file is checked
# before its first commit.
list_files() { git ls-files --cached --others --exclude-standard -- "$@"; }
cpp_sources() { list_files 'src/*.cpp' 'src/*.hpp' 'tests/cpp/*.cpp' 'tests/cpp/*.hpp' 'tests/ctime/*.cpp' 'fuzz/*.cpp' 'fuzz/*.hpp'; }
tidy_sources() { list_files 'src/core/*.cpp' 'src/bindings/*.cpp'; }

# External vectors are never committed: fetch them, or check the ones on disk.
step "test vectors"
python scripts/fetch_vectors.py

step "configure and build (warnings are errors)"
cmake -S . -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DPYBBS_BUILD_PYTHON=ON \
  -DPYBBS_BUILD_TESTS=ON \
  -DPYBBS_BUILD_ORACLE=ON \
  -DPYBBS_TEST_HOOKS=ON \
  -DPython_EXECUTABLE="$(command -v python)" \
  -Dnanobind_DIR="$(python -m nanobind --cmake_dir)" >/dev/null
cmake --build "$BUILD_DIR" -j "$JOBS"

step "C++ unit tests"
ctest --test-dir "$BUILD_DIR" --output-on-failure -j "$JOBS"

step "clang-format"
cpp_sources | xargs clang-format --dry-run --Werror

step "clang-tidy"
tidy_sources | xargs -P "$JOBS" -n 1 clang-tidy -p "$BUILD_DIR" --quiet

step "cppcheck"
cppcheck --quiet --std=c++20 --language=c++ --enable=all --inconclusive \
  --check-level=exhaustive \
  --error-exitcode=1 --inline-suppr \
  --suppress=missingIncludeSystem --suppress=unmatchedSuppression \
  --suppress=checkersReport --suppress=unusedFunction \
  -I src -I extern/blst/bindings --suppress='*:extern/blst/*' \
  src/core src/bindings

step "coding standard"
python tools/check_power_of_ten.py

step "ruff"
ruff check .
ruff format --check .

step "install into the virtualenv (test hooks on)"
python -m pip install --quiet --no-build-isolation --no-deps \
  --config-settings=cmake.define.PYBBS_TEST_HOOKS=ON --editable .

step "mypy"
python -m mypy

step "pytest (Python coverage has to be 100%)"
python -m pytest --cov --cov-report=term

printf '\nAll checks passed.\n'
