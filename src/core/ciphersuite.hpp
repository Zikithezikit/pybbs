// The two BLS12-381 ciphersuites of the draft (section 7.2) and their
// domain separation tags.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "limits.hpp"
#include "status.hpp"

namespace pybbs::core {

enum class Ciphersuite : std::uint8_t {
  bls12_381_sha_256 = 0,
  bls12_381_shake_256 = 1,
};

// A domain separation tag under construction: at most 255 octets, as
// RFC 9380 section 5.3 requires.
struct Dst {
  std::array<std::uint8_t, max_dst_size> octets{};
  std::size_t size = 0;

  [[nodiscard]] std::span<const std::uint8_t> view() const noexcept {
    return std::span<const std::uint8_t>{octets}.first(size);
  }
};

// Appends to a tag. Fails with limit_exceeded if the result would be longer
// than 255 octets.
[[nodiscard]] Status dst_append(Dst& dst, std::span<const std::uint8_t> octets) noexcept;
[[nodiscard]] Status dst_append(Dst& dst, std::string_view text) noexcept;

// ciphersuite_id, for example "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_".
[[nodiscard]] Status ciphersuite_id(Ciphersuite suite, std::string_view& out) noexcept;

// api_id of the BBS Interface of draft section 3.5:
// ciphersuite_id || "H2G_HM2S_".
[[nodiscard]] Status make_api_id(Ciphersuite suite, Dst& out) noexcept;

// out = prefix || suffix.
[[nodiscard]] Status make_dst(std::span<const std::uint8_t> prefix, std::string_view suffix,
                              Dst& out) noexcept;

}  // namespace pybbs::core
