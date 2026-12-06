// The source of every random octet the binding draws: key material for
// generate_secret_key and the random scalars of ProofGen.
//
// random_source.cpp forwards to the operating system. A build with
// PYBBS_TEST_HOOKS compiles random_source_hooked.cpp instead, which can also
// be told to fail. See test_hooks.hpp.

#pragma once

#include <cstdint>
#include <span>

#include "core/status.hpp"

namespace pybbs::binding {

[[nodiscard]] core::Status random_bytes(std::span<std::uint8_t> out) noexcept;

// Test builds only: makes random_bytes fail until it is switched off again.
// Defined in random_source_hooked.cpp and nowhere else.
void set_random_failure(bool enabled) noexcept;

}  // namespace pybbs::binding
