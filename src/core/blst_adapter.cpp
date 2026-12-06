#include "blst_adapter.hpp"

#include <algorithm>
#include <array>
#include <cstddef>

#include "declassify.hpp"

namespace pybbs::core {

namespace {

// Bit length of the group order. Secret scalar multiplications always run
// over this many bits, whatever the value of the scalar.
constexpr std::size_t scalar_bits = 255;

// g1_msm_vartime hands blst the elements of a span as one array of blst's
// own type, so the wrappers must add nothing.
static_assert(sizeof(Scalar) == sizeof(blst_scalar));
static_assert(sizeof(G1Affine) == sizeof(blst_p1_affine));

// RFC 9380 section 8.8.1: L = 64 uniform octets for each field element.
constexpr std::size_t field_element_uniform_size = 64;

}  // namespace

Status scalar_from_bytes(const std::span<const std::uint8_t> in, Scalar& out) noexcept {
  if (in.size() != scalar_size) {
    return Status::invalid_length;
  }
  blst_scalar_from_bendian(&out.value, in.data());
  // blst_sk_check is true exactly for values in [1, r - 1].
  if (!declassify(blst_sk_check(&out.value))) {
    out = Scalar{};
    return Status::invalid_scalar;
  }
  return Status::ok;
}

Status scalar_from_wide_bytes(const std::span<const std::uint8_t> in, Scalar& out) noexcept {
  if (in.size() != expand_len) {
    return Status::invalid_length;
  }
  // Returns false exactly when the reduced value is zero.
  if (!declassify(blst_scalar_from_be_bytes(&out.value, in.data(), in.size()))) {
    out = Scalar{};
    return Status::invalid_scalar;
  }
  return Status::ok;
}

Status scalar_to_bytes(const Scalar& scalar, const std::span<std::uint8_t> out) noexcept {
  if (out.size() != scalar_size) {
    return Status::invalid_length;
  }
  if (!declassify(blst_scalar_fr_check(&scalar.value))) {
    return Status::invalid_scalar;
  }
  blst_bendian_from_scalar(out.data(), &scalar.value);
  return Status::ok;
}

Status scalar_add_ct(const Scalar& a, const Scalar& b, Scalar& out) noexcept {
  if (!declassify(blst_sk_check(&a.value)) || !declassify(blst_sk_check(&b.value))) {
    return Status::invalid_scalar;
  }
  // blst reports whether the sum is non-zero.
  if (!declassify(blst_sk_add_n_check(&out.value, &a.value, &b.value))) {
    out = Scalar{};
    return Status::invalid_scalar;
  }
  return Status::ok;
}

Status scalar_inverse_ct(const Scalar& a, Scalar& out) noexcept {
  if (!declassify(blst_sk_check(&a.value))) {
    return Status::invalid_scalar;
  }
  blst_sk_inverse(&out.value, &a.value);
  return Status::ok;
}

Status scalar_sub_ct(const Scalar& a, const Scalar& b, Scalar& out) noexcept {
  if (!declassify(blst_sk_check(&a.value)) || !declassify(blst_sk_check(&b.value))) {
    return Status::invalid_scalar;
  }
  if (!declassify(blst_sk_sub_n_check(&out.value, &a.value, &b.value))) {
    out = Scalar{};
    return Status::invalid_scalar;
  }
  return Status::ok;
}

Status scalar_mul_ct(const Scalar& a, const Scalar& b, Scalar& out) noexcept {
  if (!declassify(blst_sk_check(&a.value)) || !declassify(blst_sk_check(&b.value))) {
    return Status::invalid_scalar;
  }
  if (!declassify(blst_sk_mul_n_check(&out.value, &a.value, &b.value))) {
    out = Scalar{};
    return Status::invalid_scalar;
  }
  return Status::ok;
}

Status scalar_equal(const Scalar& a, const Scalar& b, bool& equal) noexcept {
  equal = false;
  if (!declassify(blst_sk_check(&a.value)) || !declassify(blst_sk_check(&b.value))) {
    return Status::invalid_scalar;
  }
  // Both are fully reduced, so equal values have equal octets.
  equal = std::ranges::equal(a.value.b, b.value.b);
  return Status::ok;
}

Status expand_message_xmd_sha256(const std::span<const std::uint8_t> message,
                                 const std::span<const std::uint8_t> dst,
                                 const std::span<std::uint8_t> out) noexcept {
  // blst hashes a longer tag instead of refusing it, and returns without
  // writing anything for a longer output.
  if (dst.size() > max_dst_size || out.size() > xmd_max_output_size) {
    return Status::limit_exceeded;
  }
  if (message.size() > max_hash_input_size) {
    return Status::limit_exceeded;
  }
  blst_expand_message_xmd(out.data(), out.size(), message.data(), message.size(), dst.data(),
                          dst.size());
  return Status::ok;
}

Status hash_to_g1_xmd_sha256(const std::span<const std::uint8_t> message,
                             const std::span<const std::uint8_t> dst, G1& out) noexcept {
  // blst hashes a longer tag instead of refusing it.
  if (dst.size() > max_dst_size || message.size() > max_hash_input_size) {
    return Status::limit_exceeded;
  }
  if (dst.empty()) {
    return Status::invalid_length;
  }
  blst_hash_to_g1(&out.value, message.data(), message.size(), dst.data(), dst.size(), nullptr, 0);
  if (blst_p1_is_inf(&out.value)) {
    return Status::internal_error;
  }
  return Status::ok;
}

Status g1_from_uniform_bytes(const std::span<const std::uint8_t> in, G1& out) noexcept {
  if (in.size() != 2 * field_element_uniform_size) {
    return Status::invalid_length;
  }
  blst_fp u0{};
  blst_fp u1{};
  // Each half is reduced modulo the field prime p.
  blst_fp_from_be_bytes(&u0, in.first(field_element_uniform_size).data(),
                        field_element_uniform_size);
  blst_fp_from_be_bytes(&u1, in.last(field_element_uniform_size).data(),
                        field_element_uniform_size);
  blst_map_to_g1(&out.value, &u0, &u1);
  if (blst_p1_is_inf(&out.value)) {
    return Status::invalid_point;
  }
  return Status::ok;
}

Status g1_from_bytes(const std::span<const std::uint8_t> in, G1Affine& out) noexcept {
  if (in.size() != g1_point_size) {
    return Status::invalid_length;
  }
  // Checks the flag bits, that x is below p and that the point is on the
  // curve. It accepts the identity and points outside G1.
  if (!declassify(blst_p1_uncompress(&out.value, in.data()) == BLST_SUCCESS)) {
    out = G1Affine{};
    return Status::invalid_point;
  }
  if (declassify(blst_p1_affine_is_inf(&out.value)) ||
      !declassify(blst_p1_affine_in_g1(&out.value))) {
    out = G1Affine{};
    return Status::invalid_point;
  }
  return Status::ok;
}

Status g1_to_bytes(const G1Affine& point, const std::span<std::uint8_t> out) noexcept {
  if (out.size() != g1_point_size) {
    return Status::invalid_length;
  }
  if (declassify(blst_p1_affine_is_inf(&point.value)) ||
      !declassify(blst_p1_affine_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  blst_p1_affine_compress(out.data(), &point.value);
  return Status::ok;
}

Status g2_from_bytes(const std::span<const std::uint8_t> in, G2Affine& out) noexcept {
  if (in.size() != g2_point_size) {
    return Status::invalid_length;
  }
  // As for G1: this accepts the identity and points outside G2.
  if (blst_p2_uncompress(&out.value, in.data()) != BLST_SUCCESS) {
    out = G2Affine{};
    return Status::invalid_point;
  }
  if (blst_p2_affine_is_inf(&out.value) || !blst_p2_affine_in_g2(&out.value)) {
    out = G2Affine{};
    return Status::invalid_point;
  }
  return Status::ok;
}

Status g2_to_bytes(const G2Affine& point, const std::span<std::uint8_t> out) noexcept {
  if (out.size() != g2_point_size) {
    return Status::invalid_length;
  }
  if (declassify(blst_p2_affine_is_inf(&point.value)) ||
      !declassify(blst_p2_affine_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  blst_p2_affine_compress(out.data(), &point.value);
  return Status::ok;
}

Status g1_equal(const G1Affine& a, const G1Affine& b, bool& equal) noexcept {
  equal = false;
  if (blst_p1_affine_is_inf(&a.value) || blst_p1_affine_is_inf(&b.value)) {
    return Status::invalid_point;
  }
  equal = blst_p1_affine_is_equal(&a.value, &b.value);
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
  if (!declassify(blst_sk_check(&scalar.value))) {
    return Status::invalid_scalar;
  }
  if (!declassify(blst_p1_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  blst_p1_mult(&out.value, &point.value, &scalar.value.b[0], scalar_bits);
  return Status::ok;
}

Status g2_mult_ct(const G2& point, const Scalar& scalar, G2& out) noexcept {
  if (!declassify(blst_sk_check(&scalar.value))) {
    return Status::invalid_scalar;
  }
  if (!declassify(blst_p2_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  blst_p2_mult(&out.value, &point.value, &scalar.value.b[0], scalar_bits);
  return Status::ok;
}

Status g1_negate(G1& point) noexcept {
  if (!declassify(blst_p1_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  blst_p1_cneg(&point.value, true);
  return Status::ok;
}

Status g1_add(const G1& a, const G1& b, G1& out) noexcept {
  if (!declassify(blst_p1_on_curve(&a.value)) || !declassify(blst_p1_on_curve(&b.value))) {
    return Status::invalid_point;
  }
  blst_p1_add_or_double(&out.value, &a.value, &b.value);
  return Status::ok;
}

Status g1_is_identity(const G1& point, bool& is_identity) noexcept {
  is_identity = false;
  if (!declassify(blst_p1_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  is_identity = declassify(blst_p1_is_inf(&point.value));
  return Status::ok;
}

Status g1_from_affine(const G1Affine& point, G1& out) noexcept {
  if (!declassify(blst_p1_affine_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  blst_p1_from_affine(&out.value, &point.value);
  return Status::ok;
}

std::size_t g1_msm_scratch_size(const std::size_t point_count) noexcept {
  constexpr std::size_t word_size = sizeof(std::uint64_t);
  return (blst_p1s_mult_pippenger_scratch_sizeof(point_count) + word_size - 1) / word_size;
}

Status g1_msm_vartime(const std::span<const G1Affine> points, const std::span<const Scalar> scalars,
                      const std::span<std::uint64_t> scratch, G1& out) noexcept {
  if (points.empty() || points.size() != scalars.size()) {
    return Status::invalid_length;
  }
  if (scratch.size() < g1_msm_scratch_size(points.size())) {
    return Status::buffer_too_small;
  }
  if (!std::ranges::all_of(
          points, [](const G1Affine& point) { return blst_p1_affine_on_curve(&point.value); })) {
    return Status::invalid_point;
  }
  if (!std::ranges::all_of(scalars,
                           [](const Scalar& scalar) { return blst_sk_check(&scalar.value); })) {
    return Status::invalid_scalar;
  }
  // A null second entry tells blst that the first one starts a contiguous
  // array, so the spans are passed without arrays of pointers.
  const std::array<const blst_p1_affine*, 2> point_list{&points.front().value, nullptr};
  const std::array<const std::uint8_t*, 2> scalar_list{&scalars.front().value.b[0], nullptr};
  blst_p1s_mult_pippenger(&out.value, point_list.data(), points.size(), scalar_list.data(),
                          scalar_bits, scratch.data());
  return Status::ok;
}

Status g1_to_affine(const G1& point, G1Affine& out) noexcept {
  if (!declassify(blst_p1_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  blst_p1_to_affine(&out.value, &point.value);
  return Status::ok;
}

Status g2_to_affine(const G2& point, G2Affine& out) noexcept {
  if (!declassify(blst_p2_on_curve(&point.value))) {
    return Status::invalid_point;
  }
  blst_p2_to_affine(&out.value, &point.value);
  return Status::ok;
}

Status pairing_product_is_one(const G1Affine& p0, const G2Affine& q0, const G1Affine& p1,
                              const G2Affine& q1, bool& is_one) noexcept {
  is_one = false;
  if (declassify(blst_p1_affine_is_inf(&p0.value)) ||
      declassify(blst_p1_affine_is_inf(&p1.value))) {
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
  is_one = declassify(blst_fp12_is_one(&product));
  return Status::ok;
}

}  // namespace pybbs::core
