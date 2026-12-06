#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <doctest/doctest.h>

#include "core/blst_adapter.hpp"
#include "core/limits.hpp"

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

Scalar small_scalar(const std::uint8_t value) {
  std::array<std::uint8_t, scalar_size> bytes{};
  bytes.back() = value;
  Scalar scalar{};
  REQUIRE(scalar_from_bytes(bytes, scalar) == Status::ok);
  return scalar;
}

// A full-size scalar that differs for each seed.
Scalar wide_scalar(const std::size_t seed) {
  std::array<std::uint8_t, expand_len> bytes{};
  std::size_t next = seed;
  for (std::uint8_t& octet : bytes) {
    next = (next * 1103515245U) + 12345U;
    octet = static_cast<std::uint8_t>(next >> 16U);
  }
  Scalar scalar{};
  REQUIRE(scalar_from_wide_bytes(bytes, scalar) == Status::ok);
  return scalar;
}

// The point i * G for i = 1, 2, ...
std::vector<G1Affine> multiples_of_g1(const std::size_t count) {
  G1 base{};
  REQUIRE(g1_generator(base) == Status::ok);
  std::vector<G1Affine> points(count);
  G1 sum = base;
  for (G1Affine& point : points) {
    REQUIRE(g1_to_affine(sum, point) == Status::ok);
    REQUIRE(g1_add(sum, base, sum) == Status::ok);
  }
  return points;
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

TEST_CASE("scalar_from_wide_bytes reduces modulo r and refuses zero") {
  Scalar scalar{};
  std::array<std::uint8_t, expand_len> wide{};
  CHECK(scalar_from_wide_bytes(wide, scalar) == Status::invalid_scalar);

  // r itself reduces to zero and r + 1 to one.
  const auto place = [&wide](const std::array<std::uint8_t, scalar_size>& value) {
    for (std::size_t i = 0; i < scalar_size; ++i) {
      wide.at(expand_len - scalar_size + i) = value.at(i);
    }
  };
  place(group_order);
  CHECK(scalar_from_wide_bytes(wide, scalar) == Status::invalid_scalar);
  place(order_plus(1));
  REQUIRE(scalar_from_wide_bytes(wide, scalar) == Status::ok);
  std::array<std::uint8_t, scalar_size> encoded{};
  REQUIRE(scalar_to_bytes(scalar, encoded) == Status::ok);
  std::array<std::uint8_t, scalar_size> one{};
  one[scalar_size - 1] = 1;
  CHECK(encoded == one);

  const std::span<const std::uint8_t> view{wide};
  CHECK(scalar_from_wide_bytes(view.first(expand_len - 1), scalar) == Status::invalid_length);
  CHECK(scalar_from_wide_bytes(view.first(scalar_size), scalar) == Status::invalid_length);
}

TEST_CASE("scalar_to_bytes checks the buffer and the scalar") {
  Scalar scalar{};
  std::array<std::uint8_t, scalar_size + 1> buffer{};
  const std::span<std::uint8_t> out{buffer};
  CHECK(scalar_to_bytes(scalar, out) == Status::invalid_length);
  CHECK(scalar_to_bytes(scalar, out.first(scalar_size - 1)) == Status::invalid_length);
  CHECK(scalar_to_bytes(scalar, out.first(scalar_size)) == Status::ok);
  // A value that is not reduced cannot come out of this adapter.
  blst_scalar_from_bendian(&scalar.value, group_order.data());
  CHECK(scalar_to_bytes(scalar, out.first(scalar_size)) == Status::invalid_scalar);
}

TEST_CASE("the G1 codec round trips and refuses bad encodings") {
  G1 base{};
  REQUIRE(g1_generator(base) == Status::ok);
  G1Affine affine{};
  REQUIRE(g1_to_affine(base, affine) == Status::ok);
  std::array<std::uint8_t, g1_point_size> encoded{};
  REQUIRE(g1_to_bytes(affine, encoded) == Status::ok);
  G1Affine decoded{};
  REQUIRE(g1_from_bytes(encoded, decoded) == Status::ok);
  bool equal = false;
  REQUIRE(g1_equal(affine, decoded, equal) == Status::ok);
  CHECK(equal);

  const std::span<const std::uint8_t> view{encoded};
  CHECK(g1_from_bytes(view.first(g1_point_size - 1), decoded) == Status::invalid_length);

  // The compression bit is required.
  auto uncompressed_flag = encoded;
  uncompressed_flag[0] &= 0x7f;
  CHECK(g1_from_bytes(uncompressed_flag, decoded) == Status::invalid_point);

  // The canonical encoding of the identity.
  std::array<std::uint8_t, g1_point_size> identity{};
  identity[0] = 0xc0;
  CHECK(g1_from_bytes(identity, decoded) == Status::invalid_point);

  // x is not below the field prime.
  std::array<std::uint8_t, g1_point_size> large_x{};
  large_x.fill(0xff);
  large_x[0] = 0x9f;
  CHECK(g1_from_bytes(large_x, decoded) == Status::invalid_point);

  const G1Affine infinity{};
  std::array<std::uint8_t, g1_point_size + 1> buffer{};
  const std::span<std::uint8_t> out{buffer};
  CHECK(g1_to_bytes(infinity, out.first(g1_point_size)) == Status::invalid_point);
  CHECK(g1_to_bytes(affine, out) == Status::invalid_length);
  CHECK(g1_equal(infinity, affine, equal) == Status::invalid_point);
  CHECK(g1_equal(affine, infinity, equal) == Status::invalid_point);
}

TEST_CASE("g1_from_uniform_bytes checks the length") {
  const std::array<std::uint8_t, 129> uniform{};
  const std::span<const std::uint8_t> view{uniform};
  G1 point{};
  CHECK(g1_from_uniform_bytes(view, point) == Status::invalid_length);
  CHECK(g1_from_uniform_bytes(view.first(127), point) == Status::invalid_length);
  CHECK(g1_from_uniform_bytes(view.first(128), point) == Status::ok);
}

TEST_CASE("scalar subtraction, multiplication and comparison") {
  const Scalar two = small_scalar(2);
  const Scalar three = small_scalar(3);
  Scalar out{};
  bool equal = false;
  REQUIRE(scalar_sub_ct(three, two, out) == Status::ok);
  CHECK(scalar_equal(out, small_scalar(1), equal) == Status::ok);
  CHECK(equal);
  REQUIRE(scalar_mul_ct(three, two, out) == Status::ok);
  CHECK(scalar_equal(out, small_scalar(6), equal) == Status::ok);
  CHECK(equal);
  CHECK(scalar_equal(out, two, equal) == Status::ok);
  CHECK_FALSE(equal);
  // 2 - 3 wraps around to r - 1.
  REQUIRE(scalar_sub_ct(two, three, out) == Status::ok);
  std::array<std::uint8_t, scalar_size> octets{};
  REQUIRE(scalar_to_bytes(out, octets) == Status::ok);
  CHECK(octets == order_plus(-1));

  // A zero result or a zero input is refused, and the output is cleared.
  CHECK(scalar_sub_ct(two, two, out) == Status::invalid_scalar);
  CHECK(std::ranges::all_of(out.value.b, [](const std::uint8_t octet) { return octet == 0; }));
  const Scalar zero{};
  CHECK(scalar_sub_ct(zero, two, out) == Status::invalid_scalar);
  CHECK(scalar_mul_ct(zero, two, out) == Status::invalid_scalar);
  CHECK(scalar_mul_ct(two, zero, out) == Status::invalid_scalar);
  CHECK(scalar_equal(zero, two, equal) == Status::invalid_scalar);
  CHECK_FALSE(equal);
}

TEST_CASE("g1_msm_vartime agrees with a sum of single multiplications") {
  // blst uses a windowed method below 32 points and Pippenger's from 32 on.
  for (const std::size_t count : {1UL, 2UL, 3UL, 31UL, 32UL, 33UL, 100UL, 300UL}) {
    CAPTURE(count);
    const std::vector<G1Affine> points = multiples_of_g1(count);
    std::vector<Scalar> scalars(count);
    G1 expected{};
    for (std::size_t i = 0; i < count; ++i) {
      scalars.at(i) = wide_scalar(i + (count * 1000));
      G1 point{};
      REQUIRE(g1_from_affine(points.at(i), point) == Status::ok);
      G1 term{};
      REQUIRE(g1_mult_ct(point, scalars.at(i), term) == Status::ok);
      REQUIRE(g1_add(expected, term, expected) == Status::ok);
    }
    std::vector<std::uint64_t> scratch(g1_msm_scratch_size(count));
    G1 sum{};
    REQUIRE(g1_msm_vartime(points, scalars, scratch, sum) == Status::ok);
    G1Affine sum_affine{};
    G1Affine expected_affine{};
    REQUIRE(g1_to_affine(sum, sum_affine) == Status::ok);
    REQUIRE(g1_to_affine(expected, expected_affine) == Status::ok);
    bool equal = false;
    REQUIRE(g1_equal(sum_affine, expected_affine, equal) == Status::ok);
    CHECK(equal);
  }
}

TEST_CASE("g1_msm_vartime checks its inputs") {
  std::vector<G1Affine> points = multiples_of_g1(40);
  std::vector<Scalar> scalars(points.size(), small_scalar(5));
  std::vector<std::uint64_t> scratch(g1_msm_scratch_size(points.size()));
  G1 sum{};
  CHECK(g1_msm_vartime({}, {}, scratch, sum) == Status::invalid_length);
  CHECK(g1_msm_vartime(points, std::span{scalars}.first(39), scratch, sum) ==
        Status::invalid_length);
  CHECK(g1_msm_vartime(points, scalars, std::span{scratch}.first(scratch.size() - 1), sum) ==
        Status::buffer_too_small);
  scalars.back() = Scalar{};
  CHECK(g1_msm_vartime(points, scalars, scratch, sum) == Status::invalid_scalar);
  scalars.back() = small_scalar(5);
  // Another x for the same y gives a point off the curve.
  points.back().value.x = points.front().value.x;
  CHECK(g1_msm_vartime(points, scalars, scratch, sum) == Status::invalid_point);
}
