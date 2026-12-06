# Sourced by the scripts that need clang. Sets CXX and CC to the newest
# clang found, unless they are set already.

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
  echo "$0: no clang++ found" >&2
  exit 1
fi
CC="${CC:-${CXX%++}}"
export CC CXX
