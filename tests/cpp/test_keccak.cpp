#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include <doctest/doctest.h>

#include "core/keccak.hpp"
#include "core/limits.hpp"

using namespace pybbs::core;

namespace {

// SHAKE-256 of the empty string, from NIST's SHA-3 example values.
constexpr std::array<std::uint8_t, 32> shake256_of_empty{
    0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
    0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f,
};

}  // namespace

TEST_CASE("SHAKE-256 of the empty string") {
  Shake256 state{};
  std::array<std::uint8_t, 32> output{};
  REQUIRE(shake256_absorb(state, {}) == Status::ok);
  REQUIRE(shake256_squeeze(state, output) == Status::ok);
  CHECK(output == shake256_of_empty);
}

TEST_CASE("splitting the input or the output does not change the result") {
  std::array<std::uint8_t, 300> message{};
  for (std::size_t i = 0; i < message.size(); ++i) {
    message.at(i) = static_cast<std::uint8_t>(i * 7);
  }
  const std::span<const std::uint8_t> input{message};

  Shake256 whole{};
  std::array<std::uint8_t, 400> expected{};
  REQUIRE(shake256_absorb(whole, input) == Status::ok);
  REQUIRE(shake256_squeeze(whole, expected) == Status::ok);

  Shake256 pieces{};
  std::array<std::uint8_t, 400> output{};
  const std::span<std::uint8_t> out{output};
  REQUIRE(shake256_absorb(pieces, input.first(shake256_rate - 1)) == Status::ok);
  REQUIRE(shake256_absorb(pieces, input.subspan(shake256_rate - 1, 2)) == Status::ok);
  REQUIRE(shake256_absorb(pieces, input.subspan(shake256_rate + 1)) == Status::ok);
  REQUIRE(shake256_squeeze(pieces, out.first(1)) == Status::ok);
  REQUIRE(shake256_squeeze(pieces, out.subspan(1, shake256_rate)) == Status::ok);
  REQUIRE(shake256_squeeze(pieces, out.subspan(1 + shake256_rate)) == Status::ok);
  CHECK(output == expected);
}

TEST_CASE("absorbing after squeezing is refused") {
  Shake256 state{};
  std::array<std::uint8_t, 8> output{};
  REQUIRE(shake256_squeeze(state, output) == Status::ok);
  CHECK(shake256_absorb(state, output) == Status::internal_error);
}

TEST_CASE("a corrupted state is refused") {
  std::array<std::uint8_t, 8> buffer{};
  Shake256 state{};
  state.position = shake256_rate;
  CHECK(shake256_absorb(state, buffer) == Status::internal_error);
  CHECK(shake256_squeeze(state, buffer) == Status::internal_error);
  state.squeezing = true;
  state.position = shake256_rate + 1;
  CHECK(shake256_squeeze(state, buffer) == Status::internal_error);
}

TEST_CASE("SHAKE-256 input and output limits") {
  std::vector<std::uint8_t> large(max_hash_input_size + 1);
  const std::span<std::uint8_t> view{large};
  Shake256 state{};
  CHECK(shake256_absorb(state, view) == Status::limit_exceeded);
  CHECK(shake256_absorb(state, view.first(max_hash_input_size)) == Status::ok);
  CHECK(shake256_squeeze(state, view.first(xof_max_output_size + 1)) == Status::limit_exceeded);
  CHECK(shake256_squeeze(state, view.first(xof_max_output_size)) == Status::ok);
}
