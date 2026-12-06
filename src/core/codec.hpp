// The encodings of public keys, signatures and proofs (draft section
// 4.2.5), with every check the octets_to_* procedures list.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "blst_adapter.hpp"
#include "status.hpp"

namespace pybbs::core {

// A signature (A, e): A is in G1 and not the identity, e is in [1, r - 1].
struct Signature {
  G1Affine a;
  Scalar e;
};

// The fixed part of a proof: (Abar, Bbar, D, e^, r1^, r3^, c). The scalars
// m^_j of the undisclosed messages are kept in a separate span.
struct Proof {
  G1Affine a_bar;
  G1Affine b_bar;
  G1Affine d;
  Scalar e_hat;
  Scalar r1_hat;
  Scalar r3_hat;
  Scalar challenge;
};

// octets_to_pubkey: the point has to be a canonical encoding, in G2 and not
// the identity.
[[nodiscard]] Status octets_to_pubkey(std::span<const std::uint8_t> in, G2Affine& out) noexcept;
[[nodiscard]] Status pubkey_to_octets(const G2Affine& point, std::span<std::uint8_t> out) noexcept;

[[nodiscard]] Status octets_to_signature(std::span<const std::uint8_t> in, Signature& out) noexcept;
[[nodiscard]] Status signature_to_octets(const Signature& signature,
                                         std::span<std::uint8_t> out) noexcept;

// The number of undisclosed messages U a proof of this length carries.
// Fails with invalid_length unless the length is 272 + 32 * U, and with
// limit_exceeded if U is above max_messages. Call this before anything else
// is done with a proof.
[[nodiscard]] Status proof_undisclosed_count(std::size_t octet_count, std::size_t& count) noexcept;

// The length of a proof with this many undisclosed messages.
[[nodiscard]] Status proof_size(std::size_t undisclosed_count, std::size_t& size) noexcept;

// octets_to_proof. undisclosed has to have exactly the length that
// proof_undisclosed_count gives for in.size().
[[nodiscard]] Status octets_to_proof(std::span<const std::uint8_t> in, Proof& out,
                                     std::span<Scalar> undisclosed) noexcept;
[[nodiscard]] Status proof_to_octets(const Proof& proof, std::span<const Scalar> undisclosed,
                                     std::span<std::uint8_t> out) noexcept;

}  // namespace pybbs::core
