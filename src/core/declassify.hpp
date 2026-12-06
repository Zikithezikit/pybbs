// Marks data derived from secrets as public, for the constant-time test.

#pragma once

#include <cstdint>
#include <span>

namespace pybbs::core {

// The checks that validate a secret scalar or point (in range, not zero, on
// the curve, not the identity) run in constant time, and the code then
// branches on their result. That branch reveals one bit, which is the same
// for every valid input, so it reveals nothing about the secret. Each such
// result goes through declassify before the branch.
//
// This version returns the value unchanged. The constant-time test in
// tests/ctime links one that also tells valgrind the value is defined, so
// that memcheck reports every other branch or index that depends on a secret.
[[nodiscard]] bool declassify(bool value) noexcept;

// The same for octets that are public once computed, such as a public key
// derived from the secret key.
void declassify(std::span<const std::uint8_t> octets) noexcept;

}  // namespace pybbs::core
