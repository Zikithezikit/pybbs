// Helpers shared by the core tests.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <doctest/doctest.h>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/generators.hpp"
#include "core/hash.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"

namespace pybbs::core::testing {

// A value of the enum that is not one of its enumerators.
inline constexpr auto unknown_suite = static_cast<Ciphersuite>(7);

using Octets = std::vector<std::uint8_t>;
using MessageViews = std::vector<std::span<const std::uint8_t>>;

// r - 1, the largest valid scalar.
inline constexpr std::array<std::uint8_t, scalar_size> r_minus_one{
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
};

inline std::array<std::uint8_t, scalar_size> scalar_octets(const std::uint8_t value) {
  std::array<std::uint8_t, scalar_size> octets{};
  octets.back() = value;
  return octets;
}

inline Scalar scalar_of(const std::span<const std::uint8_t> octets) {
  Scalar scalar{};
  REQUIRE(scalar_from_bytes(octets, scalar) == Status::ok);
  return scalar;
}

inline std::array<std::uint8_t, public_key_size> public_key_of(const Scalar& secret_key) {
  G2Affine point{};
  REQUIRE(sk_to_pk(secret_key, point) == Status::ok);
  std::array<std::uint8_t, public_key_size> octets{};
  REQUIRE(pubkey_to_octets(point, octets) == Status::ok);
  return octets;
}

inline Dst api_id_of(const Ciphersuite suite) {
  Dst api_id{};
  REQUIRE(make_api_id(suite, api_id) == Status::ok);
  return api_id;
}

inline std::vector<G1Affine> generators_for(const Ciphersuite suite,
                                            const std::size_t message_count) {
  std::vector<G1Affine> generators(message_count + 1);
  GeneratorState state{};
  REQUIRE(create_generators(suite, api_id_of(suite).view(), state, generators) == Status::ok);
  return generators;
}

inline bool all_zero(const std::span<const std::byte> octets) {
  return std::ranges::all_of(octets, [](const std::byte octet) { return octet == std::byte{0}; });
}

}  // namespace pybbs::core::testing
