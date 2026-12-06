// Shared by the harnesses: the input as a span and a hard stop for a broken
// property.

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

namespace pybbs::fuzz {

// libFuzzer hands over a pointer and a length. This is the one place that
// turns them into a span.
[[nodiscard]] inline std::span<const std::uint8_t> input(const std::uint8_t* const data,
                                                         const std::size_t size) noexcept {
  return {data, size};
}

// Stops the process, which libFuzzer reports as a crash with the input that
// caused it.
inline void require(const bool condition) noexcept {
  if (!condition) {
    std::abort();
  }
}

}  // namespace pybbs::fuzz
