// The only interface between the core and blst.
//
// This header takes blst's types and nothing else from it. Every call into
// blst is in blst_adapter.cpp, which is also the only file that builds the
// arrays of pointers some blst functions take.
//
// Functions whose name ends in _ct use only constant-time operations and are
// safe for secret scalars. Functions whose name ends in _vartime are for
// public data only.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include <blst.h>

#include "limits.hpp"
#include "status.hpp"

namespace pybbs::core {

// An integer modulo the group order r, little-endian. Values built by this
// adapter are always fully reduced.
struct Scalar {
  blst_scalar value;
};

// Points of G1 in Jacobian and affine coordinates, and of G2.
struct G1 {
  blst_p1 value;
};
struct G1Affine {
  blst_p1_affine value;
};
struct G2 {
  blst_p2 value;
};
struct G2Affine {
  blst_p2_affine value;
};

// Reads a 32-octet big-endian integer. Fails with invalid_scalar unless the
// value is in [1, r - 1].
[[nodiscard]] Status scalar_from_bytes(std::span<const std::uint8_t> in, Scalar& out) noexcept;

// Reads a big-endian integer of expand_len octets and reduces it modulo r.
// Fails with invalid_scalar if the result is zero.
[[nodiscard]] Status scalar_from_wide_bytes(std::span<const std::uint8_t> in, Scalar& out) noexcept;

// Writes the scalar as 32 big-endian octets.
[[nodiscard]] Status scalar_to_bytes(const Scalar& scalar, std::span<std::uint8_t> out) noexcept;

// out = a + b modulo r, in constant time. Fails with invalid_scalar if the
// sum is zero.
[[nodiscard]] Status scalar_add_ct(const Scalar& a, const Scalar& b, Scalar& out) noexcept;

// out = 1 / a modulo r, in constant time. a is in [1, r - 1].
[[nodiscard]] Status scalar_inverse_ct(const Scalar& a, Scalar& out) noexcept;

// out = a - b and out = a * b modulo r, in constant time. Fail with
// invalid_scalar if the result is zero.
[[nodiscard]] Status scalar_sub_ct(const Scalar& a, const Scalar& b, Scalar& out) noexcept;
[[nodiscard]] Status scalar_mul_ct(const Scalar& a, const Scalar& b, Scalar& out) noexcept;

// Sets equal to whether two scalars are the same. Variable time: for public
// scalars only.
[[nodiscard]] Status scalar_equal(const Scalar& a, const Scalar& b, bool& equal) noexcept;

// expand_message_xmd with SHA-256 (RFC 9380 section 5.3.1). out is at most
// xmd_max_output_size octets and dst at most max_dst_size.
[[nodiscard]] Status expand_message_xmd_sha256(std::span<const std::uint8_t> message,
                                               std::span<const std::uint8_t> dst,
                                               std::span<std::uint8_t> out) noexcept;

// hash_to_curve of the suite BLS12381G1_XMD:SHA-256_SSWU_RO_ (RFC 9380
// section 8.8.1). Fails with internal_error if the result is the identity.
[[nodiscard]] Status hash_to_g1_xmd_sha256(std::span<const std::uint8_t> message,
                                           std::span<const std::uint8_t> dst, G1& out) noexcept;

// The part of hash_to_curve after expand_message (RFC 9380 section 3): reads
// two field elements from 128 uniform octets, maps both to the curve with
// the simplified SWU map, adds them and clears the cofactor. Fails with
// invalid_point if the result is the identity.
[[nodiscard]] Status g1_from_uniform_bytes(std::span<const std::uint8_t> in, G1& out) noexcept;

// octets_to_point_E1 and point_to_octets_E1 for compressed points (draft
// section 7.2). Decoding accepts only points of G1 other than the identity:
// the encoding has to be canonical, on the curve and in the subgroup.
[[nodiscard]] Status g1_from_bytes(std::span<const std::uint8_t> in, G1Affine& out) noexcept;
[[nodiscard]] Status g1_to_bytes(const G1Affine& point, std::span<std::uint8_t> out) noexcept;

// octets_to_point_E2 and point_to_octets_E2 with the same rules, for G2.
[[nodiscard]] Status g2_from_bytes(std::span<const std::uint8_t> in, G2Affine& out) noexcept;
[[nodiscard]] Status g2_to_bytes(const G2Affine& point, std::span<std::uint8_t> out) noexcept;

// Sets equal to whether two points other than the identity are the same.
// Variable time: for public points only.
[[nodiscard]] Status g1_equal(const G1Affine& a, const G1Affine& b, bool& equal) noexcept;

// The base points BP1 and BP2 of the draft.
[[nodiscard]] Status g1_generator(G1& out) noexcept;
[[nodiscard]] Status g2_generator(G2& out) noexcept;

// out = point * scalar, in constant time over all 255 bits of the scalar.
[[nodiscard]] Status g1_mult_ct(const G1& point, const Scalar& scalar, G1& out) noexcept;
[[nodiscard]] Status g2_mult_ct(const G2& point, const Scalar& scalar, G2& out) noexcept;

// point = -point.
[[nodiscard]] Status g1_negate(G1& point) noexcept;

// out = a + b. Handles equal points and the identity, without branching on
// the points.
[[nodiscard]] Status g1_add(const G1& a, const G1& b, G1& out) noexcept;

// Sets is_identity to whether the point is the identity of G1.
[[nodiscard]] Status g1_is_identity(const G1& point, bool& is_identity) noexcept;

[[nodiscard]] Status g1_from_affine(const G1Affine& point, G1& out) noexcept;

// The scratch space, in 64-bit words, that g1_msm_vartime needs for this
// many points. It grows with the number of points.
[[nodiscard]] std::size_t g1_msm_scratch_size(std::size_t point_count) noexcept;

// out = points[0] * scalars[0] + ... with Pippenger's method. Variable time:
// for public points and scalars only, which in this library means
// ProofVerify. The spans have the same, non-zero length.
[[nodiscard]] Status g1_msm_vartime(std::span<const G1Affine> points,
                                    std::span<const Scalar> scalars,
                                    std::span<std::uint64_t> scratch, G1& out) noexcept;

[[nodiscard]] Status g1_to_affine(const G1& point, G1Affine& out) noexcept;
[[nodiscard]] Status g2_to_affine(const G2& point, G2Affine& out) noexcept;

// Sets is_one to whether e(p0, q0) * e(p1, q1) is the identity of GT. Fails
// with invalid_point if any input is the identity, for which the pairing is
// not computed.
[[nodiscard]] Status pairing_product_is_one(const G1Affine& p0, const G2Affine& q0,
                                            const G1Affine& p1, const G2Affine& q1,
                                            bool& is_one) noexcept;

}  // namespace pybbs::core
