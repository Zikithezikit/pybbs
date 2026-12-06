// The structured inputs of Verify and ProofVerify, shared by fuzz_verify,
// fuzz_proof_verify and fuzz_differential, and the calls into the core.
//
// Verify layout: one octet whose low bit chooses the suite and whose next
// four bits give the number of messages (0 to 15), the public key (96
// octets), the signature (80 octets), then the header and each message as
// one length octet followed by that many octets. A short input ends the list
// early.
//
// ProofVerify layout: one octet whose low bit chooses the suite and whose
// other seven bits give the number R of disclosed messages, the public key
// (96 octets), the proof length as two big-endian octets and the proof, then
// the header, the presentation header and the R disclosed messages, each as
// one length octet followed by that many octets, and last the R indexes, one
// octet each. A short input ends early: missing parts are empty and missing
// indexes 0.

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/limits.hpp"
#include "core/proof.hpp"
#include "core/signature.hpp"
#include "fuzz_input.hpp"

namespace pybbs::fuzz {

using Part = std::span<const std::uint8_t>;

[[nodiscard]] inline core::Ciphersuite suite_of(const std::uint8_t control) noexcept {
  return (control & 1U) == 0 ? core::Ciphersuite::bls12_381_sha_256
                             : core::Ciphersuite::bls12_381_shake_256;
}

struct VerifyInput {
  core::Ciphersuite suite = core::Ciphersuite::bls12_381_sha_256;
  Part public_key;
  Part signature;
  Part header;
  std::vector<Part> messages;
};

inline constexpr std::size_t max_verify_messages = 15;
static_assert(max_verify_messages <= max_messages);
inline constexpr std::size_t verify_fixed_size = 1 + core::public_key_size + core::signature_size;
inline constexpr std::size_t max_part_size = 255;

// Reads the Verify layout. False if the input is shorter than its fixed part.
[[nodiscard]] inline bool read_verify_input(const Part octets, VerifyInput& out) {
  if (octets.size() < verify_fixed_size) {
    return false;
  }
  const std::uint8_t control = octets.front();
  out.suite = suite_of(control);
  out.public_key = octets.subspan(1, core::public_key_size);
  out.signature = octets.subspan(1 + core::public_key_size, core::signature_size);
  auto rest = octets.subspan(verify_fixed_size);
  out.header = next_part(rest);
  const std::size_t message_count = (control >> 1U) & 0x0fU;
  out.messages.clear();
  for (std::size_t index = 0; index < message_count; ++index) {
    out.messages.push_back(next_part(rest));
  }
  return true;
}

[[nodiscard]] inline core::Status call_verify(const VerifyInput& in) {
  require(in.messages.size() <= max_verify_messages && in.header.size() <= max_part_size);
  const std::size_t count = in.messages.size();
  const auto generators = std::span{generators_of(in.suite)}.first(count + 1);
  std::vector<core::Scalar> scalars(count);
  std::vector<std::uint8_t> scratch(core::signature_scratch_size(count, max_part_size));
  return core::verify(in.suite, in.public_key, in.signature, generators, in.header, in.messages,
                      scalars, scratch);
}

struct ProofVerifyInput {
  core::Ciphersuite suite = core::Ciphersuite::bls12_381_sha_256;
  Part public_key;
  Part proof;
  Part header;
  Part presentation_header;
  std::vector<Part> messages;
  std::vector<std::size_t> indexes;
};

inline constexpr std::size_t proof_length_size = 2;
inline constexpr std::size_t proof_verify_fixed_size =
    1 + core::public_key_size + proof_length_size;

// Reads the ProofVerify layout. False if the input is shorter than its fixed
// part.
[[nodiscard]] inline bool read_proof_verify_input(const Part octets, ProofVerifyInput& out) {
  if (octets.size() < proof_verify_fixed_size) {
    return false;
  }
  const std::uint8_t control = octets.front();
  out.suite = suite_of(control);
  out.public_key = octets.subspan(1, core::public_key_size);
  const auto length = octets.subspan<1 + core::public_key_size, proof_length_size>();
  const std::size_t proof_length = (std::size_t{length.front()} << 8U) | length.back();
  auto rest = octets.subspan(proof_verify_fixed_size);
  out.proof = rest.first(std::min(proof_length, rest.size()));
  rest = rest.subspan(out.proof.size());
  out.header = next_part(rest);
  out.presentation_header = next_part(rest);
  const std::size_t disclosed_count = control >> 1U;
  out.messages.clear();
  for (std::size_t index = 0; index < disclosed_count; ++index) {
    out.messages.push_back(next_part(rest));
  }
  out.indexes.assign(disclosed_count, 0);
  for (std::size_t& index : out.indexes) {
    if (!rest.empty()) {
      index = rest.front();
      rest = rest.subspan(1);
    }
  }
  return true;
}

// Calls proof_verify for a proof whose length gives this many undisclosed
// messages. The caller keeps the total within max_messages.
[[nodiscard]] inline core::Status call_proof_verify(const ProofVerifyInput& in,
                                                    const std::size_t undisclosed) {
  const std::size_t disclosed_count = in.messages.size();
  const std::size_t count = undisclosed + disclosed_count;
  require(count <= max_messages && in.indexes.size() == disclosed_count);
  const auto generators = std::span{generators_of(in.suite)}.first(count + 1);
  std::vector<core::Scalar> disclosed_scalars(disclosed_count);
  std::vector<core::Scalar> commitments(undisclosed);
  std::vector<core::G1Affine> msm_points(count + core::t2_extra_terms);
  std::vector<core::Scalar> msm_scalars(count + core::t2_extra_terms);
  std::vector<std::uint64_t> msm_scratch(core::g1_msm_scratch_size(msm_points.size()));
  std::vector<std::uint8_t> scratch(core::proof_scratch_size(
      count, disclosed_count, in.header.size(), in.presentation_header.size()));
  const core::ProofVerifyWorkspace workspace{.disclosed_scalars = disclosed_scalars,
                                             .commitments = commitments,
                                             .msm_points = msm_points,
                                             .msm_scalars = msm_scalars,
                                             .msm_scratch = msm_scratch,
                                             .scratch = scratch};
  return core::proof_verify(in.suite, in.public_key, in.proof, generators, in.header,
                            in.presentation_header, in.messages, in.indexes, workspace);
}

}  // namespace pybbs::fuzz
