#!/usr/bin/env bash
# clang-tidy and cppcheck over src/core and src/bindings, with the settings in
# .clang-tidy. scripts/check.sh runs this after its build; the daily
# static-analysis workflow runs it on its own.
#
#   scripts/analyze_cpp.sh [build directory]    default: build/dev
#
# The build directory must hold compile_commands.json from a configure with
# PYBBS_BUILD_PYTHON=ON, so that the bindings are analyzed too.
set -euo pipefail

cd "$(dirname "$0")/.."

BUILD_DIR="${1:-build/dev}"
JOBS=$(python -c 'import os; print(os.cpu_count() or 1)')

if [ ! -f "$BUILD_DIR/compile_commands.json" ]; then
  echo "scripts/analyze_cpp.sh: $BUILD_DIR/compile_commands.json is missing; configure first" >&2
  exit 1
fi

printf '\n== clang-tidy\n'
git ls-files --cached --others --exclude-standard -- 'src/core/*.cpp' 'src/bindings/*.cpp' |
  xargs -P "$JOBS" -n 1 clang-tidy -p "$BUILD_DIR" --quiet

printf '\n== cppcheck\n'
cppcheck --quiet --std=c++20 --language=c++ --enable=all --inconclusive \
  --check-level=exhaustive \
  --error-exitcode=1 --inline-suppr \
  --suppress=missingIncludeSystem --suppress=unmatchedSuppression \
  --suppress=checkersReport --suppress=unusedFunction \
  -I src -I extern/blst/bindings --suppress='*:extern/blst/*' \
  src/core src/bindings
