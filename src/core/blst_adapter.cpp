#include "blst_adapter.hpp"

#include <array>
#include <cstddef>

namespace pybbs::core {

namespace {

// Bit length of the group order. Secret scalar multiplications always run
// over this many bits, whatever the value of the scalar.
constexpr std::size_t scalar_bits = 255;

}  // namespace

Status scalar_from_bytes(const std::span<const std::uint8_t> in, Scalar& out) noexcept {
  if (in.size() != scalar_size) {
    return Status::invalid_length;
  }
  blst_scalar_from_bendian(&out.value, in.data());
  // blst_sk_check is true exactly for values in [1, r - 1].
  if (!blst_sk_check(&out.value)) {
    out = Scalar{};
    return Status::invalid_scalar;
  }
  return Status::ok;
}

Status g1_generator(G1& out) noexcept {
  const blst_p1* const generator = blst_p1_generator();
  if (generator == nullptr) {
    return Status::internal_error;
  }
  out.value = *generator;
  return Status::ok;
}

Status g2_generator(G2& out) noexcept {
  const blst_p2* const generator = blst_p2_generator();
  if (generator == nullptr) {
    return Status::internal_error;
  }
  out.value = *generator;
  return Status::ok;
}

Status g1_mult_ct(const G1& point, const Scalar& scalar, G1& out) noexcept {
  if (!blst_sk_check(&scalar.value)) {
    return Status::invalid_scalar;
  }
  if (!blst_p1_on_curve(&point.value)) {
    return Status::invalid_point;
  }
  blst_p1_mult(&out.value, &point.value, &scalar.value.b[0], scalar_bits);
  return Status::ok;
}

Status g2_mult_ct(const G2& point, const Scalar& scalar, G2& out) noexcept {
  if (!blst_sk_check(&scalar.value)) {
    return Status::invalid_scalar;
  }
  if (!blst_p2_on_curve(&point.value)) {
    return Status::invalid_point;
  }
  blst_p2_mult(&out.value, &point.value, &scalar.value.b[0], scalar_bits);
  return Status::ok;
}

Status g1_negate(G1& point) noexcept {
  if (!blst_p1_on_curve(&point.value)) {
    return Status::invalid_point;
  }
  blst_p1_cneg(&point.value, true);
  return Status::ok;
}

Status g1_to_affine(const G1& point, G1Affine& out) noexcept {
  if (!blst_p1_on_curve(&point.value)) {
    return Status::invalid_point;
  }
  blst_p1_to_affine(&out.value, &point.value);
  return Status::ok;
}

Status g2_to_affine(const G2& point, G2Affine& out) noexcept {
  if (!blst_p2_on_curve(&point.value)) {
    return Status::invalid_point;
  }
  blst_p2_to_affine(&out.value, &point.value);
  return Status::ok;
}

Status pairing_product_is_one(const G1Affine& p0, const G2Affine& q0, const G1Affine& p1,
                              const G2Affine& q1, bool& is_one) noexcept {
  is_one = false;
  if (blst_p1_affine_is_inf(&p0.value) || blst_p1_affine_is_inf(&p1.value)) {
    return Status::invalid_point;
  }
  if (blst_p2_affine_is_inf(&q0.value) || blst_p2_affine_is_inf(&q1.value)) {
    return Status::invalid_point;
  }
  const std::array<const blst_p1_affine*, 2> g1_points{&p0.value, &p1.value};
  const std::array<const blst_p2_affine*, 2> g2_points{&q0.value, &q1.value};
  blst_fp12 product{};
  blst_miller_loop_n(&product, g2_points.data(), g1_points.data(), g1_points.size());
  blst_final_exp(&product, &product);
  is_one = blst_fp12_is_one(&product);
  return Status::ok;
}

}  // namespace pybbs::core
