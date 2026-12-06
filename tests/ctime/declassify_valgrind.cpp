// The versions of declassify that the constant-time test links in place of
// src/core/declassify.cpp. They tell valgrind memcheck that the value is
// defined, so a branch on it is not reported.

#include <cstdint>
#include <span>

#include <valgrind/memcheck.h>

#include "core/declassify.hpp"

namespace pybbs::core {

bool declassify(bool value) noexcept {
  VALGRIND_MAKE_MEM_DEFINED(&value, sizeof value);
  return value;
}

void declassify(const std::span<const std::uint8_t> octets) noexcept {
  VALGRIND_MAKE_MEM_DEFINED(octets.data(), octets.size());
}

}  // namespace pybbs::core
