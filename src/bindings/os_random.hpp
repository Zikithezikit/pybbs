// Random octets from the operating system.

#pragma once

#include <cstdint>
#include <span>

#include "core/status.hpp"

namespace pybbs::binding {

// Fills out from getrandom (Linux), getentropy (macOS and the BSDs) or
// BCryptGenRandom (Windows). Returns randomness_failure if the system call
// fails. There is no fallback source.
[[nodiscard]] core::Status os_random(std::span<std::uint8_t> out) noexcept;

}  // namespace pybbs::binding
