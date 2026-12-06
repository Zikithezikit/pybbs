#include "declassify.hpp"

namespace pybbs::core {

// The shipped versions do nothing. See declassify.hpp.

bool declassify(const bool value) noexcept {
  return value;
}

void declassify(const std::span<const std::uint8_t> /*octets*/) noexcept {
}

}  // namespace pybbs::core
