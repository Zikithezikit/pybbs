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

// The base points BP1 and BP2 of the draft.
[[nodiscard]] Status g1_generator(G1& out) noexcept;
[[nodiscard]] Status g2_generator(G2& out) noexcept;

// out = point * scalar, in constant time over all 255 bits of the scalar.
[[nodiscard]] Status g1_mult_ct(const G1& point, const Scalar& scalar, G1& out) noexcept;
[[nodiscard]] Status g2_mult_ct(const G2& point, const Scalar& scalar, G2& out) noexcept;

// point = -point.
[[nodiscard]] Status g1_negate(G1& point) noexcept;

[[nodiscard]] Status g1_to_affine(const G1& point, G1Affine& out) noexcept;
[[nodiscard]] Status g2_to_affine(const G2& point, G2Affine& out) noexcept;

// Sets is_one to whether e(p0, q0) * e(p1, q1) is the identity of GT. Fails
// with invalid_point if any input is the identity, for which the pairing is
// not computed.
[[nodiscard]] Status pairing_product_is_one(const G1Affine& p0, const G2Affine& q0,
                                            const G1Affine& p1, const G2Affine& q1,
                                            bool& is_one) noexcept;

}  // namespace pybbs::core
