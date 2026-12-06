// The hash operations of the draft and of RFC 9380, for both ciphersuites.
//
// The SHA-256 suite uses expand_message_xmd and the SHAKE-256 suite uses
// expand_message_xof. Everything above expand_message is shared.

#pragma once

#include <cstdint>
#include <span>

#include "blst_adapter.hpp"
#include "ciphersuite.hpp"
#include "status.hpp"

namespace pybbs::core {

// RFC 9380 section 5.3: fills out with uniform octets derived from message
// and dst. Fails with limit_exceeded if dst is longer than 255 octets, if
// the message is longer than max_hash_input_size or if out is longer than
// the variant allows, and with invalid_length if out or dst is empty.
[[nodiscard]] Status expand_message(Ciphersuite suite, std::span<const std::uint8_t> message,
                                    std::span<const std::uint8_t> dst,
                                    std::span<std::uint8_t> out) noexcept;

// Draft section 4.2.2. The draft's procedure can return zero, with a
// probability of about 2^-255. Here that is reported as internal_error, so
// the result is always in [1, r - 1].
[[nodiscard]] Status hash_to_scalar(Ciphersuite suite, std::span<const std::uint8_t> message,
                                    std::span<const std::uint8_t> dst, Scalar& out) noexcept;

// hash_to_curve of the suites BLS12381G1_XMD:SHA-256_SSWU_RO_ (RFC 9380
// section 8.8.1) and BLS12381G1_XOF:SHAKE-256_SSWU_RO_ (draft appendix A.1).
// The result is in G1 and is not the identity.
[[nodiscard]] Status hash_to_curve_g1(Ciphersuite suite, std::span<const std::uint8_t> message,
                                      std::span<const std::uint8_t> dst, G1& out) noexcept;

// Draft section 4.1.2: out[i] = hash_to_scalar(messages[i], map_dst) with
// map_dst = api_id || "MAP_MSG_TO_SCALAR_AS_HASH_". The two spans have the
// same length, at most max_messages.
[[nodiscard]] Status messages_to_scalars(Ciphersuite suite, std::span<const std::uint8_t> api_id,
                                         std::span<const std::span<const std::uint8_t>> messages,
                                         std::span<Scalar> out) noexcept;

}  // namespace pybbs::core
