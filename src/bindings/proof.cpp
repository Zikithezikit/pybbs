#include "proof.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <nanobind/stl/vector.h>

#include "convert.hpp"
#include "core/blst_adapter.hpp"
#include "core/codec.hpp"
#include "core/limits.hpp"
#include "core/proof.hpp"
#include "core/signature.hpp"
#include "core/status.hpp"
#include "errors.hpp"
#include "generator_cache.hpp"
#include "random_source.hpp"

namespace pybbs::binding {

namespace {

using Messages = std::vector<std::span<const std::uint8_t>>;

// The size checks of both operations that decide how much memory a call
// takes. They run before anything is allocated for it.
[[nodiscard]] core::Status check_inputs(const std::span<const std::uint8_t> header,
                                        const std::span<const std::uint8_t> presentation_header,
                                        const Messages& messages,
                                        const std::vector<std::size_t>& indexes,
                                        const std::size_t message_count) noexcept {
  if (header.size() > core::max_header_size ||
      presentation_header.size() > core::max_presentation_header_size) {
    return core::Status::limit_exceeded;
  }
  if (const core::Status status = core::check_messages(messages); !core::is_ok(status)) {
    return status;
  }
  return core::check_disclosed_indexes(indexes, message_count);
}

[[nodiscard]] nanobind::bytes proof_gen(const int suite, const nanobind::bytes& public_key,
                                        const nanobind::bytes& signature,
                                        const nanobind::bytes& header,
                                        const nanobind::bytes& presentation_header,
                                        const std::vector<nanobind::bytes>& messages,
                                        const nanobind::list& disclosed_indexes) {
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  std::vector<std::size_t> indexes;
  if (!read_indexes(disclosed_indexes, indexes)) {
    raise_for_status(core::Status::invalid_index);
  }
  const Messages views = views_of(messages);
  const std::span<const std::uint8_t> header_octets = view(header);
  const std::span<const std::uint8_t> ph_octets = view(presentation_header);
  raise_for_status(check_inputs(header_octets, ph_octets, views, indexes, views.size()));
  const std::size_t undisclosed = views.size() - indexes.size();
  std::size_t size = 0;
  raise_for_status(core::proof_size(undisclosed, size));

  SecretBuffer<core::Scalar> message_scalars{views.size()};
  std::vector<core::Scalar> disclosed_scalars(indexes.size());
  SecretBuffer<core::Scalar> random_scalars{undisclosed + core::proof_fixed_random_count};
  SecretOctets random_octets{core::proof_random_octets_size(undisclosed)};
  std::vector<std::uint8_t> scratch(core::proof_scratch_size(
      views.size(), indexes.size(), header_octets.size(), ph_octets.size()));
  std::vector<std::uint8_t> proof(size);
  const core::ProofGenWorkspace workspace{
      .random_octets = random_octets.span(),
      .message_scalars = message_scalars.span(),
      .disclosed_scalars = disclosed_scalars,
      .random_scalars = random_scalars.span(),
      .scratch = scratch,
  };
  core::Status status = core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    Generators generators;
    status = random_bytes(random_octets.span());
    if (core::is_ok(status)) {
      status = cached_generators(ciphersuite, views.size() + 1, generators);
    }
    if (core::is_ok(status)) {
      status = core::proof_gen(ciphersuite, view(public_key), view(signature),
                               std::span{*generators}.first(views.size() + 1), header_octets,
                               ph_octets, views, indexes, workspace, proof);
    }
  }
  raise_for_status(status);
  return to_bytes(proof);
}

// Every reason for INVALID gives False. Only a wrong argument type raises.
[[nodiscard]] bool proof_verify(const int suite, const nanobind::bytes& public_key,
                                const nanobind::bytes& proof, const nanobind::bytes& header,
                                const nanobind::bytes& presentation_header,
                                const std::vector<nanobind::bytes>& disclosed_messages,
                                const nanobind::list& disclosed_indexes) {
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  std::vector<std::size_t> indexes;
  const bool indexes_read = read_indexes(disclosed_indexes, indexes);
  std::size_t undisclosed = 0;
  if (!core::is_ok(core::proof_undisclosed_count(proof.size(), undisclosed)) || !indexes_read ||
      public_key.size() != core::public_key_size || disclosed_messages.size() != indexes.size() ||
      indexes.size() > core::max_messages - undisclosed) {
    return false;
  }
  const std::size_t message_count = undisclosed + indexes.size();
  const Messages views = views_of(disclosed_messages);
  const std::span<const std::uint8_t> header_octets = view(header);
  const std::span<const std::uint8_t> ph_octets = view(presentation_header);
  if (!core::is_ok(check_inputs(header_octets, ph_octets, views, indexes, message_count))) {
    return false;
  }

  std::vector<core::Scalar> disclosed_scalars(indexes.size());
  std::vector<core::Scalar> commitments(undisclosed);
  std::vector<core::G1Affine> msm_points(message_count + core::t2_extra_terms);
  std::vector<core::Scalar> msm_scalars(message_count + core::t2_extra_terms);
  std::vector<std::uint64_t> msm_scratch(core::g1_msm_scratch_size(msm_points.size()));
  std::vector<std::uint8_t> scratch(core::proof_scratch_size(
      message_count, indexes.size(), header_octets.size(), ph_octets.size()));
  const core::ProofVerifyWorkspace workspace{
      .disclosed_scalars = disclosed_scalars,
      .commitments = commitments,
      .msm_points = msm_points,
      .msm_scalars = msm_scalars,
      .msm_scratch = msm_scratch,
      .scratch = scratch,
  };
  core::Status status = core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    Generators generators;
    status = cached_generators(ciphersuite, message_count + 1, generators);
    if (core::is_ok(status)) {
      status = core::proof_verify(ciphersuite, view(public_key), view(proof),
                                  std::span{*generators}.first(message_count + 1), header_octets,
                                  ph_octets, views, indexes, workspace);
    }
  }
  return core::is_ok(status);
}

}  // namespace

void register_proof_functions(nanobind::module_& module) {
  module.def("proof_gen", &proof_gen,
             nanobind::sig("def proof_gen(suite: int, public_key: bytes, signature: bytes, "
                           "header: bytes, presentation_header: bytes, "
                           "messages: collections.abc.Sequence[bytes], "
                           "disclosed_indexes: list[int], /) -> bytes"),
             "ProofGen of the draft. Raises for every input it does not accept.");
  module.def("proof_verify", &proof_verify,
             nanobind::sig("def proof_verify(suite: int, public_key: bytes, proof: bytes, "
                           "header: bytes, presentation_header: bytes, "
                           "disclosed_messages: collections.abc.Sequence[bytes], "
                           "disclosed_indexes: list[int], /) -> bool"),
             "ProofVerify of the draft. Returns False for every input it does not accept.");
}

}  // namespace pybbs::binding
