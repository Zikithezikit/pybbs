// Result codes of the core library.
//
// The core is built without exceptions. Every function reports its outcome
// through this enum and the compiler rejects a call that ignores it.

#pragma once

#include <cstdint>

namespace pybbs::core {

enum class Status : std::uint8_t {
  ok = 0,
  // An input does not have the length the operation requires.
  invalid_length,
  // An input is larger than a limit in limits.hpp.
  limit_exceeded,
  // A scalar is zero or not below the group order.
  invalid_scalar,
  // A point encoding is malformed, off the curve, outside the subgroup, or
  // the identity where the identity is not allowed.
  invalid_point,
  // A disclosed index is out of range, repeated or out of order.
  invalid_index,
  // The public key passed to Sign does not belong to the secret key.
  key_mismatch,
  // A signature or proof was well formed but did not verify.
  verification_failed,
  // A caller-provided output or scratch span is too small. This is a bug in
  // the caller, not a property of the input.
  buffer_too_small,
  // The operating system could not provide random bytes.
  randomness_failure,
  // A known-answer test did not produce the expected value.
  self_test_failed,
  // A condition the specification treats as an abort, or a guard that
  // cannot be reached with valid internal state.
  internal_error,
};

[[nodiscard]] constexpr bool is_ok(const Status status) noexcept {
  return status == Status::ok;
}

}  // namespace pybbs::core
