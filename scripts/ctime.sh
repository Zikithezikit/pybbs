#!/usr/bin/env bash
# Build the constant-time test and run it under valgrind memcheck. Any report
# that tests/ctime/blst.supp does not explain fails.
#
#   scripts/ctime.sh
#
# Needs valgrind, with its header valgrind/memcheck.h. CC and CXX pick the
# compiler. Set VALGRIND_INCLUDE_DIR if the header is not in a standard place.
set -euo pipefail

cd "$(dirname "$0")/.."

BUILD_DIR="${BUILD_DIR:-build/ctime}"

# The optimization level is the one the wheels use. -g does not change the
# generated code; it gives valgrind the source lines the suppressions match.
cmake -S . -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS=-g -DCMAKE_CXX_FLAGS=-g \
  -DPYBBS_BUILD_CTIME=ON \
  ${VALGRIND_INCLUDE_DIR:+-DVALGRIND_INCLUDE_DIR="$VALGRIND_INCLUDE_DIR"}
cmake --build "$BUILD_DIR"

valgrind --error-exitcode=1 --track-origins=yes \
  --suppressions=tests/ctime/blst.supp "$BUILD_DIR/tests/ctime/ctime_test"
