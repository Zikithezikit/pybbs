#!/usr/bin/env bash
# Build the libFuzzer harnesses with AddressSanitizer and UBSan and run each
# one for a while. Any crash, sanitizer report or broken property fails.
#
#   scripts/fuzz.sh [seconds per harness]    default: 60
#
# Needs clang. CXX and CC are used when set, otherwise the newest clang found.
set -euo pipefail

cd "$(dirname "$0")/.."

SECONDS_PER_HARNESS="${1:-60}"
BUILD_DIR="build/fuzz"
JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"

find_clang() {
  local candidate
  for candidate in clang++ /usr/lib/llvm-*/bin/clang++; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
    fi
  done | sort -V | tail -n 1
}

CXX="${CXX:-$(find_clang)}"
if [ -z "$CXX" ]; then
  echo "scripts/fuzz.sh: no clang++ found" >&2
  exit 1
fi
CC="${CC:-${CXX%++}}"

python scripts/fetch_vectors.py
python scripts/make_fuzz_corpus.py

cmake -S . -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" \
  -DPYBBS_BUILD_FUZZERS=ON -DPYBBS_SANITIZE=address,undefined
cmake --build "$BUILD_DIR" --parallel "$JOBS"

export ASAN_OPTIONS="detect_leaks=1:strict_string_checks=1"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

for harness in "$BUILD_DIR"/fuzz/fuzz_*; do
  name="$(basename "$harness")"
  log="$BUILD_DIR/$name.log"
  echo
  echo "== $name for ${SECONDS_PER_HARNESS}s"
  # A proof of 4096 octets has 119 undisclosed messages, enough for the
  # decoder's loop. Longer inputs only slow the run down.
  if ! "$harness" -max_total_time="$SECONDS_PER_HARNESS" -max_len=4096 -timeout=10 \
    -print_final_stats=1 -artifact_prefix="$BUILD_DIR/$name-" "fuzz/corpus/$name" >"$log" 2>&1; then
    cat "$log"
    echo "scripts/fuzz.sh: $name failed; the input is next to $log" >&2
    exit 1
  fi
  grep -E '^(Done|stat::)' "$log"
done

echo
echo "Fuzzing finished without a finding."
