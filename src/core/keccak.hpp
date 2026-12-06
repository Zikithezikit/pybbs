// SHAKE-256, the extendable-output function of FIPS 202.
//
// Usage: start from a value-initialized Shake256, call shake256_absorb any
// number of times, then shake256_squeeze any number of times. The first
// squeeze pads the input and ends the absorbing phase.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "status.hpp"

namespace pybbs::core {

// Keccak-f[1600] works on 25 lanes of 64 bits.
inline constexpr std::size_t keccak_lanes = 25;
// SHAKE-256 has a capacity of 512 bits, which leaves a rate of 1088 bits.
inline constexpr std::size_t shake256_rate = 136;

struct Shake256 {
  std::array<std::uint64_t, keccak_lanes> lanes{};
  // Octets absorbed into, or squeezed from, the current block.
  std::size_t position = 0;
  bool squeezing = false;
};

// Absorbs data. Fails with limit_exceeded for more than max_hash_input_size
// octets in one call and with internal_error after the first squeeze.
[[nodiscard]] Status shake256_absorb(Shake256& state, std::span<const std::uint8_t> data) noexcept;

// Writes the next out.size() octets of output. Fails with limit_exceeded for
// more than xof_max_output_size octets in one call.
[[nodiscard]] Status shake256_squeeze(Shake256& state, std::span<std::uint8_t> out) noexcept;

}  // namespace pybbs::core
