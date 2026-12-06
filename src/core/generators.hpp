// create_generators (draft section 4.1.1) and the fixed point P1 (draft
// section 7.2).

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "blst_adapter.hpp"
#include "ciphersuite.hpp"
#include "limits.hpp"
#include "status.hpp"

namespace pybbs::core {

// Q_1 and one generator per message.
inline constexpr std::size_t max_generators = max_messages + 1;

// Where create_generators stopped. The draft allows caching the value v to
// extend a list of generators later. A value-initialized state starts a new
// list.
struct GeneratorState {
  std::array<std::uint8_t, expand_len> v{};
  // Number of generators produced so far.
  std::size_t count = 0;
};

// Writes the next out.size() generators of the list and advances state.
// Starting from a new state, the result is create_generators(out.size(),
// api_id). Fails with limit_exceeded if the list would grow beyond
// max_generators.
[[nodiscard]] Status create_generators(Ciphersuite suite, std::span<const std::uint8_t> api_id,
                                       GeneratorState& state, std::span<G1Affine> out) noexcept;

// P1 of the ciphersuite, decoded from the constant the draft gives.
[[nodiscard]] Status fixed_point_p1(Ciphersuite suite, G1Affine& out) noexcept;

// P1 computed the way the draft defines it. The self-test compares it with
// the constant.
[[nodiscard]] Status compute_p1(Ciphersuite suite, G1Affine& out) noexcept;

}  // namespace pybbs::core
