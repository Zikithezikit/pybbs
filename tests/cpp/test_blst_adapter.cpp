#include <array>
#include <cstdint>

#include <doctest/doctest.h>

#include "core/blst_adapter.hpp"

using namespace pybbs::core;

namespace {

// The group order r, big-endian.
constexpr std::array<std::uint8_t, scalar_size> group_order{
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
};

std::array<std::uint8_t, scalar_size> order_plus(const int delta) {
  auto bytes = group_order;
  bytes[scalar_size - 1] = static_cast<std::uint8_t>(bytes[scalar_size - 1] + delta);
  return bytes;
}

}  // namespace

TEST_CASE("scalar_from_bytes accepts exactly the range 1 to r - 1") {
  Scalar scalar{};
  const std::array<std::uint8_t, scalar_size> zero{};
  CHECK(scalar_from_bytes(zero, scalar) == Status::invalid_scalar);

  auto one = zero;
  one[scalar_size - 1] = 1;
  CHECK(scalar_from_bytes(one, scalar) == Status::ok);

  CHECK(scalar_from_bytes(order_plus(-1), scalar) == Status::ok);
  CHECK(scalar_from_bytes(group_order, scalar) == Status::invalid_scalar);
  CHECK(scalar_from_bytes(order_plus(1), scalar) == Status::invalid_scalar);

  std::array<std::uint8_t, scalar_size> all_ones{};
  all_ones.fill(0xff);
  CHECK(scalar_from_bytes(all_ones, scalar) == Status::invalid_scalar);
}

TEST_CASE("scalar_from_bytes rejects other lengths") {
  Scalar scalar{};
  const std::array<std::uint8_t, scalar_size + 1> long_input{1};
  const std::span<const std::uint8_t> view{long_input};
  CHECK(scalar_from_bytes(view, scalar) == Status::invalid_length);
  CHECK(scalar_from_bytes(view.first(scalar_size - 1), scalar) == Status::invalid_length);
  CHECK(scalar_from_bytes(view.first(0), scalar) == Status::invalid_length);
}

TEST_CASE("the pairing check refuses the identity") {
  G1 base_g1{};
  G2 base_g2{};
  REQUIRE(g1_generator(base_g1) == Status::ok);
  REQUIRE(g2_generator(base_g2) == Status::ok);
  G1Affine p{};
  G2Affine q{};
  REQUIRE(g1_to_affine(base_g1, p) == Status::ok);
  REQUIRE(g2_to_affine(base_g2, q) == Status::ok);

  const G1Affine identity_g1{};
  const G2Affine identity_g2{};
  bool is_one = true;
  CHECK(pairing_product_is_one(identity_g1, q, p, q, is_one) == Status::invalid_point);
  CHECK_FALSE(is_one);
  CHECK(pairing_product_is_one(p, q, identity_g1, q, is_one) == Status::invalid_point);
  CHECK(pairing_product_is_one(p, identity_g2, p, q, is_one) == Status::invalid_point);
  CHECK(pairing_product_is_one(p, q, p, identity_g2, is_one) == Status::invalid_point);
}

TEST_CASE("e(P, Q) * e(-P, Q) is the identity") {
  G1 base_g1{};
  G2 base_g2{};
  REQUIRE(g1_generator(base_g1) == Status::ok);
  REQUIRE(g2_generator(base_g2) == Status::ok);
  G1Affine p{};
  G1Affine minus_p{};
  G2Affine q{};
  REQUIRE(g1_to_affine(base_g1, p) == Status::ok);
  REQUIRE(g1_negate(base_g1) == Status::ok);
  REQUIRE(g1_to_affine(base_g1, minus_p) == Status::ok);
  REQUIRE(g2_to_affine(base_g2, q) == Status::ok);

  bool is_one = false;
  CHECK(pairing_product_is_one(p, q, minus_p, q, is_one) == Status::ok);
  CHECK(is_one);
  CHECK(pairing_product_is_one(p, q, p, q, is_one) == Status::ok);
  CHECK_FALSE(is_one);
}
