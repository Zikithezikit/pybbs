// The source of every random octet the binding draws: key material for
// generate_secret_key and the random scalars of ProofGen.
//
// random_source.cpp forwards to the operating system. A build with
// PYBBS_TEST_HOOKS compiles random_source_hooked.cpp instead, which can also
// be told to fail. See test_hooks.hpp.

#pragma once

#include <cstdint>
#include <span>

#include "core/ciphersuite.hpp"
#include "core/status.hpp"

namespace pybbs::binding {

[[nodiscard]] core::Status random_bytes(std::span<std::uint8_t> out) noexcept;

// Test builds only, defined in random_source_hooked.cpp and nowhere else.
//
// set_random_failure makes random_bytes fail until it is switched off
// again. use_seeded_random makes it return expand_message(suite, seed, dst,
// length), the mocked random scalars of the draft's proof fixtures, until
// use_os_random is called.
void set_random_failure(bool enabled) noexcept;
void use_seeded_random(core::Ciphersuite suite, std::span<const std::uint8_t> seed,
                       std::span<const std::uint8_t> dst);
void use_os_random();

}  // namespace pybbs::binding
