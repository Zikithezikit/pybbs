// Sign and Verify (draft sections 3.5.1 and 3.5.2) and the core operations
// under them (sections 3.6.1 and 3.6.2).
//
// The core operations take the api_id as an argument, as the draft does.
// sign and verify are the operations of the BBS Signatures Interface, whose
// api_id is ciphersuite_id || "H2G_HM2S_".
//
// Everything here runs in constant time with respect to the secret key, the
// messages and the signature. Verify is included, because a holder runs it
// on messages that may never be disclosed.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "blst_adapter.hpp"
#include "ciphersuite.hpp"
#include "codec.hpp"
#include "limits.hpp"
#include "status.hpp"

namespace pybbs::core {

// The scratch space the functions below need for a call with this many
// messages and a header of this length. It holds the input of
// calculate_domain, which is longer than the input of the hash for e.
[[nodiscard]] constexpr std::size_t signature_scratch_size(const std::size_t message_count,
                                                           const std::size_t header_size) noexcept {
  return public_key_size + length_prefix_size + ((message_count + 1) * g1_point_size) +
         max_dst_size + length_prefix_size + header_size;
}

// Checks the number of messages, the length of each and the sum of the
// lengths against limits.hpp.
[[nodiscard]] Status check_messages(
    std::span<const std::span<const std::uint8_t>> messages) noexcept;

// Draft section 4.2.3. generators holds Q_1 and one generator per message.
[[nodiscard]] Status calculate_domain(Ciphersuite suite, std::span<const std::uint8_t> public_key,
                                      std::span<const G1Affine> generators,
                                      std::span<const std::uint8_t> header,
                                      std::span<const std::uint8_t> api_id,
                                      std::span<std::uint8_t> scratch, Scalar& domain) noexcept;

// B = P1 + Q_1 * domain + H_1 * msg_1 + ... + H_L * msg_L, step 3 of
// CoreSign and step 2 of CoreVerify. Uses one constant-time multiplication
// per term.
[[nodiscard]] Status compute_b(Ciphersuite suite, std::span<const G1Affine> generators,
                               const Scalar& domain, std::span<const Scalar> messages,
                               G1& b) noexcept;

// Steps 4 and 5 of CoreSign: A = B * (1 / (SK + e)). Fails with
// internal_error if SK + e is zero modulo r or if A is the identity, the two
// cases the draft lets an implementation refuse.
[[nodiscard]] Status finish_signature(const Scalar& secret_key, const Scalar& e, const G1& b,
                                      Signature& out) noexcept;

// Step 3 of CoreVerify for a B from compute_b: h(A, W) * h(A * e - B, BP2)
// is the identity of GT. Returns ok for VALID and verification_failed for
// INVALID.
[[nodiscard]] Status check_signature_pairing(const G2Affine& w, const Signature& signature,
                                             const G1& b) noexcept;

// CoreSign. The caller has checked that public_key belongs to secret_key.
// The part of scratch that held secret values is wiped before the function
// returns.
[[nodiscard]] Status core_sign(Ciphersuite suite, const Scalar& secret_key,
                               std::span<const std::uint8_t> public_key,
                               std::span<const G1Affine> generators,
                               std::span<const std::uint8_t> header,
                               std::span<const Scalar> messages,
                               std::span<const std::uint8_t> api_id,
                               std::span<std::uint8_t> scratch, Signature& out) noexcept;

// CoreVerify on a decoded signature and public key. public_key is the
// encoding w was decoded from. Returns ok for VALID and verification_failed
// for INVALID.
[[nodiscard]] Status core_verify(Ciphersuite suite, std::span<const std::uint8_t> public_key,
                                 const G2Affine& w, const Signature& signature,
                                 std::span<const G1Affine> generators,
                                 std::span<const std::uint8_t> header,
                                 std::span<const Scalar> messages,
                                 std::span<const std::uint8_t> api_id,
                                 std::span<std::uint8_t> scratch) noexcept;

// Sign. generators holds create_generators(messages.size() + 1, api_id).
// message_scalars is working space with one element per message, and
// scratch has at least signature_scratch_size octets. Both hold secret
// values during the call, which are wiped before it returns. On failure the
// signature is all zeros.
//
// Fails with key_mismatch if public_key is not SkToPk(secret_key).
[[nodiscard]] Status sign(Ciphersuite suite, std::span<const std::uint8_t> secret_key,
                          std::span<const std::uint8_t> public_key,
                          std::span<const G1Affine> generators,
                          std::span<const std::uint8_t> header,
                          std::span<const std::span<const std::uint8_t>> messages,
                          std::span<Scalar> message_scalars, std::span<std::uint8_t> scratch,
                          std::span<std::uint8_t> signature) noexcept;

// Verify, with the same working space as sign. Returns ok for VALID. Every
// other status means INVALID; it says which check failed.
[[nodiscard]] Status verify(Ciphersuite suite, std::span<const std::uint8_t> public_key,
                            std::span<const std::uint8_t> signature,
                            std::span<const G1Affine> generators,
                            std::span<const std::uint8_t> header,
                            std::span<const std::span<const std::uint8_t>> messages,
                            std::span<Scalar> message_scalars,
                            std::span<std::uint8_t> scratch) noexcept;

}  // namespace pybbs::core
