#include "keccak.hpp"

#include <bit>

#include "limits.hpp"

namespace pybbs::core {

namespace {

constexpr std::size_t keccak_rounds = 24;
constexpr std::size_t lane_octets = 8;
constexpr std::size_t row_size = 5;

// FIPS 202 section 3.2.5: the round constants of the iota step.
constexpr std::array<std::uint64_t, keccak_rounds> round_constants{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

// FIPS 202 section 3.2.2: the rotation of lane (x, y) in the rho step, at
// index x + 5 * y.
constexpr std::array<int, keccak_lanes> rho_offsets{
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
};

// SHAKE appends the bits 1111 to the message. Together with the first bit
// of the pad10*1 padding that is the octet 0x1f. The last padding bit is the
// top bit of the last octet of the block.
constexpr std::uint8_t shake_suffix = 0x1f;
constexpr std::uint8_t padding_end = 0x80;

using Lanes = std::array<std::uint64_t, keccak_lanes>;

// FIPS 202 section 3.3: Keccak-f[1600], 24 rounds of theta, rho, pi, chi and
// iota.
void permute(Lanes& lanes) noexcept {
  for (const std::uint64_t round_constant : round_constants) {
    // Theta: xor each lane with the parities of two neighbouring columns.
    std::array<std::uint64_t, row_size> parity{};
    for (std::size_t x = 0; x < row_size; ++x) {
      parity.at(x) =
          lanes.at(x) ^ lanes.at(x + 5) ^ lanes.at(x + 10) ^ lanes.at(x + 15) ^ lanes.at(x + 20);
    }
    for (std::size_t x = 0; x < row_size; ++x) {
      const std::uint64_t mix =
          parity.at((x + 4) % row_size) ^ std::rotl(parity.at((x + 1) % row_size), 1);
      for (std::size_t y = 0; y < row_size; ++y) {
        lanes.at(x + (row_size * y)) ^= mix;
      }
    }
    // Rho and pi: rotate each lane and move lane (x, y) to (y, 2x + 3y).
    Lanes moved{};
    for (std::size_t x = 0; x < row_size; ++x) {
      for (std::size_t y = 0; y < row_size; ++y) {
        const std::size_t from = x + (row_size * y);
        const std::size_t to = y + (row_size * (((2 * x) + (3 * y)) % row_size));
        moved.at(to) = std::rotl(lanes.at(from), rho_offsets.at(from));
      }
    }
    // Chi: the only non-linear step, row by row.
    for (std::size_t row = 0; row < keccak_lanes; row += row_size) {
      for (std::size_t x = 0; x < row_size; ++x) {
        lanes.at(row + x) = moved.at(row + x) ^ (~moved.at(row + ((x + 1) % row_size)) &
                                                 moved.at(row + ((x + 2) % row_size)));
      }
    }
    // Iota.
    lanes.front() ^= round_constant;
  }
}

// The state is a string of octets in which lane i holds octets 8i to 8i + 7,
// least significant first (FIPS 202 section B.1).
void xor_octet(Lanes& lanes, const std::size_t position, const std::uint8_t octet) noexcept {
  const auto shift = static_cast<unsigned>(lane_octets * (position % lane_octets));
  lanes.at(position / lane_octets) ^= std::uint64_t{octet} << shift;
}

[[nodiscard]] std::uint8_t read_octet(const Lanes& lanes, const std::size_t position) noexcept {
  const auto shift = static_cast<unsigned>(lane_octets * (position % lane_octets));
  return static_cast<std::uint8_t>(lanes.at(position / lane_octets) >> shift);
}

}  // namespace

Status shake256_absorb(Shake256& state, const std::span<const std::uint8_t> data) noexcept {
  if (state.squeezing || state.position >= shake256_rate) {
    return Status::internal_error;
  }
  if (data.size() > max_hash_input_size) {
    return Status::limit_exceeded;
  }
  for (const std::uint8_t octet : data) {
    xor_octet(state.lanes, state.position, octet);
    ++state.position;
    if (state.position == shake256_rate) {
      permute(state.lanes);
      state.position = 0;
    }
  }
  return Status::ok;
}

Status shake256_squeeze(Shake256& state, const std::span<std::uint8_t> out) noexcept {
  if (state.position > shake256_rate || (!state.squeezing && state.position == shake256_rate)) {
    return Status::internal_error;
  }
  if (out.size() > xof_max_output_size) {
    return Status::limit_exceeded;
  }
  if (!state.squeezing) {
    xor_octet(state.lanes, state.position, shake_suffix);
    xor_octet(state.lanes, shake256_rate - 1, padding_end);
    permute(state.lanes);
    state.position = 0;
    state.squeezing = true;
  }
  for (std::uint8_t& octet : out) {
    if (state.position == shake256_rate) {
      permute(state.lanes);
      state.position = 0;
    }
    octet = read_octet(state.lanes, state.position);
    ++state.position;
  }
  return Status::ok;
}

}  // namespace pybbs::core
