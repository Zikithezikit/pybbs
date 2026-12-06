// Shared by the harnesses: the input as a span, a hard stop for a broken
// property, and the pieces of the structured layouts.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/generators.hpp"

namespace pybbs::fuzz {

// libFuzzer hands over a pointer and a length. This is the one place that
// turns them into a span.
[[nodiscard]] inline std::span<const std::uint8_t> input(const std::uint8_t* const data,
                                                         const std::size_t size) noexcept {
  return {data, size};
}

// Stops the process, which libFuzzer reports as a crash with the input that
// caused it.
inline void require(const bool condition) noexcept {
  if (!condition) {
    std::abort();
  }
}

// The most messages a structured harness signs or proves, so that the
// generators are computed once per process.
inline constexpr std::size_t max_messages = 40;

using GeneratorList = std::array<core::G1Affine, max_messages + 1>;

// The generators of one suite, computed on first use.
[[nodiscard]] inline const GeneratorList& generators_of(const core::Ciphersuite suite) {
  static const auto make = [](const core::Ciphersuite which) {
    GeneratorList list{};
    core::Dst api_id{};
    require(core::is_ok(core::make_api_id(which, api_id)));
    core::GeneratorState state{};
    require(core::is_ok(core::create_generators(which, api_id.view(), state, list)));
    return list;
  };
  static const GeneratorList sha = make(core::Ciphersuite::bls12_381_sha_256);
  static const GeneratorList shake = make(core::Ciphersuite::bls12_381_shake_256);
  return suite == core::Ciphersuite::bls12_381_sha_256 ? sha : shake;
}

// The next part of the input as one length octet and that many octets, or
// what is left of it. Empty once the input is used up.
[[nodiscard]] inline std::span<const std::uint8_t> next_part(std::span<const std::uint8_t>& rest) {
  if (rest.empty()) {
    return {};
  }
  const std::size_t size = std::min<std::size_t>(rest.front(), rest.size() - 1);
  const auto part = rest.subspan(1, size);
  rest = rest.subspan(1 + size);
  return part;
}

}  // namespace pybbs::fuzz
