// ProofGen and ProofVerify (draft sections 3.5.3 and 3.5.4), the core
// operations under them (3.6.3 and 3.6.4) and the proof subroutines (3.7).
//
// ProofGen runs in constant time with respect to the signature, the
// undisclosed messages and the random scalars. ProofVerify sees public
// values only and uses a variable-time multi-scalar multiplication.

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

#include "blst_adapter.hpp"
#include "ciphersuite.hpp"
#include "codec.hpp"
#include "limits.hpp"
#include "signature.hpp"
#include "status.hpp"

namespace pybbs::core {

// The points of T2 in ProofVerifyInit besides one generator per message:
// P1, Q_1 and D.
inline constexpr std::size_t t2_extra_terms = 3;

// r1, r2, e~, r1~ and r3~. ProofGen draws one more per undisclosed message.
inline constexpr std::size_t proof_fixed_random_count = 5;

// The points and the domain of a ProofInitRes (section 3.7.1). The indexes
// and the messages stay with the caller.
struct ProofInitResult {
  G1Affine a_bar;
  G1Affine b_bar;
  G1Affine d;
  G1Affine t1;
  G1Affine t2;
  Scalar domain;
};

// The random octets ProofGen needs: expand_len for each random scalar.
[[nodiscard]] constexpr std::size_t proof_random_octets_size(
    const std::size_t undisclosed_count) noexcept {
  return (undisclosed_count + proof_fixed_random_count) * expand_len;
}

// The length of the input of ProofChallengeCalculate.
[[nodiscard]] constexpr std::size_t challenge_input_size(
    const std::size_t disclosed_count, const std::size_t presentation_header_size) noexcept {
  constexpr std::size_t point_count = 5;
  return length_prefix_size + (disclosed_count * (length_prefix_size + scalar_size)) +
         (point_count * g1_point_size) + scalar_size + length_prefix_size +
         presentation_header_size;
}

// The scratch space of proof_gen and proof_verify: the longer of the inputs
// of calculate_domain and of the challenge.
[[nodiscard]] constexpr std::size_t proof_scratch_size(
    const std::size_t message_count, const std::size_t disclosed_count,
    const std::size_t header_size, const std::size_t presentation_header_size) noexcept {
  return std::max(signature_scratch_size(message_count, header_size),
                  challenge_input_size(disclosed_count, presentation_header_size));
}

static_assert(challenge_input_size(max_messages, max_presentation_header_size) <=
              max_hash_input_size);

// At most message_count indexes, strictly ascending and each below
// message_count. Unsorted input is refused, not sorted. Fails with
// invalid_index.
[[nodiscard]] Status check_disclosed_indexes(std::span<const std::size_t> indexes,
                                             std::size_t message_count) noexcept;

// ProofChallengeCalculate. disclosed_messages holds the scalars of the
// disclosed messages, in the order of the indexes.
[[nodiscard]] Status proof_challenge(Ciphersuite suite, const ProofInitResult& init,
                                     std::span<const std::size_t> disclosed_indexes,
                                     std::span<const Scalar> disclosed_messages,
                                     std::span<const std::uint8_t> presentation_header,
                                     std::span<const std::uint8_t> api_id,
                                     std::span<std::uint8_t> scratch, Scalar& challenge) noexcept;

// The random octets and the working space of proof_gen, sized for L
// messages of which R are disclosed and U = L - R are not.
struct ProofGenWorkspace {
  // proof_random_octets_size(U) fresh random octets, of which each run of
  // expand_len becomes one random scalar. Secret.
  std::span<const std::uint8_t> random_octets;
  // L scalars, secret during the call.
  std::span<Scalar> message_scalars;
  // R scalars.
  std::span<Scalar> disclosed_scalars;
  // U + proof_fixed_random_count scalars, secret during the call.
  std::span<Scalar> random_scalars;
  // At least proof_scratch_size octets.
  std::span<std::uint8_t> scratch;
};

// ProofGen. generators holds create_generators(L + 1, api_id) and proof
// has proof_size(U) octets.
//
// The signature is verified first: verification_failed means it is not a
// signature of these messages under this key. The secret parts of the
// workspace are wiped before the function returns. On failure the proof is
// all zeros.
[[nodiscard]] Status proof_gen(Ciphersuite suite, std::span<const std::uint8_t> public_key,
                               std::span<const std::uint8_t> signature,
                               std::span<const G1Affine> generators,
                               std::span<const std::uint8_t> header,
                               std::span<const std::uint8_t> presentation_header,
                               std::span<const std::span<const std::uint8_t>> messages,
                               std::span<const std::size_t> disclosed_indexes,
                               const ProofGenWorkspace& workspace,
                               std::span<std::uint8_t> proof) noexcept;

// The working space of proof_verify, sized for a proof with U undisclosed
// messages and R disclosed ones, L = U + R.
struct ProofVerifyWorkspace {
  // R scalars.
  std::span<Scalar> disclosed_scalars;
  // U scalars.
  std::span<Scalar> commitments;
  // L + 3 points and scalars for the multi-scalar multiplication of T2.
  std::span<G1Affine> msm_points;
  std::span<Scalar> msm_scalars;
  // At least g1_msm_scratch_size(L + 3) words.
  std::span<std::uint64_t> msm_scratch;
  // At least proof_scratch_size octets.
  std::span<std::uint8_t> scratch;
};

// ProofVerifyInit on a decoded proof. Reads the disclosed scalars and the
// commitments from the workspace.
[[nodiscard]] Status proof_verify_init(Ciphersuite suite, std::span<const std::uint8_t> public_key,
                                       const Proof& proof, std::span<const G1Affine> generators,
                                       std::span<const std::uint8_t> header,
                                       std::span<const std::size_t> disclosed_indexes,
                                       std::span<const std::uint8_t> api_id,
                                       const ProofVerifyWorkspace& workspace,
                                       ProofInitResult& out) noexcept;

// ProofVerify. The proof length is checked against the message cap before
// anything else. generators holds create_generators(L + 1, api_id). Returns
// ok for VALID; every other status means INVALID and says which check
// failed.
[[nodiscard]] Status proof_verify(Ciphersuite suite, std::span<const std::uint8_t> public_key,
                                  std::span<const std::uint8_t> proof,
                                  std::span<const G1Affine> generators,
                                  std::span<const std::uint8_t> header,
                                  std::span<const std::uint8_t> presentation_header,
                                  std::span<const std::span<const std::uint8_t>> disclosed_messages,
                                  std::span<const std::size_t> disclosed_indexes,
                                  const ProofVerifyWorkspace& workspace) noexcept;

}  // namespace pybbs::core
