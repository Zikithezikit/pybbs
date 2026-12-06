// ProofVerify of both suites on structured input.
//
// Layout: one octet whose low bit chooses the suite and whose other seven
// bits give the number R of disclosed messages, the public key (96 octets),
// the proof length as two big-endian octets and the proof, then the header,
// the presentation header and the R disclosed messages, each as one length
// octet followed by that many octets, and last the R indexes, one octet each.
// A short input ends early: missing parts are empty and missing indexes 0.
// The seeds are the proof fixtures, so mutations reach the multi-scalar
// multiplications and the pairing.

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
#include "fuzz_input.hpp"

namespace {

using namespace pybbs;

constexpr std::size_t length_size = 2;
constexpr std::size_t fixed_size = 1 + core::public_key_size + length_size;

[[nodiscard]] std::size_t read_length(const std::span<const std::uint8_t, length_size> octets) {
  return (std::size_t{octets.front()} << 8U) | octets.back();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const auto octets = fuzz::input(data, size);
  if (octets.size() < fixed_size) {
    return 0;
  }
  const std::uint8_t control = octets.front();
  const auto suite = (control & 1U) == 0 ? core::Ciphersuite::bls12_381_sha_256
                                         : core::Ciphersuite::bls12_381_shake_256;
  const std::size_t disclosed_count = control >> 1U;
  const auto public_key = octets.subspan(1, core::public_key_size);
  const std::size_t proof_length =
      read_length(octets.subspan<1 + core::public_key_size, length_size>());
  auto rest = octets.subspan(fixed_size);
  const auto proof = rest.first(std::min(proof_length, rest.size()));
  rest = rest.subspan(proof.size());
  const auto header = fuzz::next_part(rest);
  const auto presentation_header = fuzz::next_part(rest);
  std::vector<std::span<const std::uint8_t>> messages;
  for (std::size_t index = 0; index < disclosed_count; ++index) {
    messages.push_back(fuzz::next_part(rest));
  }
  std::vector<std::size_t> indexes(disclosed_count);
  for (std::size_t& index : indexes) {
    if (!rest.empty()) {
      index = rest.front();
      rest = rest.subspan(1);
    }
  }

  std::size_t undisclosed = 0;
  const bool length_ok = core::is_ok(core::proof_undisclosed_count(proof.size(), undisclosed));
  const std::size_t message_count = undisclosed + disclosed_count;
  if (message_count > fuzz::max_messages) {
    return 0;
  }
  const auto generators = std::span{fuzz::generators_of(suite)}.first(message_count + 1);
  std::vector<core::Scalar> disclosed_scalars(disclosed_count);
  std::vector<core::Scalar> commitments(undisclosed);
  std::vector<core::G1Affine> msm_points(message_count + core::t2_extra_terms);
  std::vector<core::Scalar> msm_scalars(message_count + core::t2_extra_terms);
  std::vector<std::uint64_t> msm_scratch(core::g1_msm_scratch_size(msm_points.size()));
  std::vector<std::uint8_t> scratch(core::proof_scratch_size(
      message_count, disclosed_count, header.size(), presentation_header.size()));
  const core::ProofVerifyWorkspace workspace{.disclosed_scalars = disclosed_scalars,
                                             .commitments = commitments,
                                             .msm_points = msm_points,
                                             .msm_scalars = msm_scalars,
                                             .msm_scratch = msm_scratch,
                                             .scratch = scratch};
  const core::Status status = core::proof_verify(suite, public_key, proof, generators, header,
                                                 presentation_header, messages, indexes, workspace);
  // A proof of the wrong length fails on that alone. Any other input is
  // accepted or refused for a reason that belongs to the input, never for a
  // reason that points at a bug.
  if (!length_ok) {
    fuzz::require(status == core::Status::invalid_length);
    return 0;
  }
  fuzz::require(status == core::Status::ok || status == core::Status::verification_failed ||
                status == core::Status::invalid_point || status == core::Status::invalid_scalar ||
                status == core::Status::invalid_index);
  return 0;
}
