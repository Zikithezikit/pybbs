// The submodule pybbs._native.test_hooks. See test_hooks.hpp.
//
// It exposes the internal operations that the specifications give test
// vectors for. Nothing here is reachable from a release build.

#include "test_hooks.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <span>
#include <string>
#include <vector>

#include <nanobind/stl/map.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "convert.hpp"
#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/generators.hpp"
#include "core/hash.hpp"
#include "core/keccak.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/proof.hpp"
#include "core/signature.hpp"
#include "errors.hpp"
#include "generator_cache.hpp"
#include "random_source.hpp"

namespace pybbs::binding {

namespace {

using Octets = std::vector<std::uint8_t>;

[[nodiscard]] nanobind::bytes scalar_bytes(const core::Scalar& scalar) {
  std::array<std::uint8_t, core::scalar_size> encoded{};
  raise_for_status(core::scalar_to_bytes(scalar, encoded));
  return to_bytes(encoded);
}

[[nodiscard]] nanobind::bytes point_bytes(const core::G1Affine& point) {
  std::array<std::uint8_t, core::g1_point_size> encoded{};
  raise_for_status(core::g1_to_bytes(point, encoded));
  return to_bytes(encoded);
}

[[nodiscard]] core::Dst api_id_of(const core::Ciphersuite suite) {
  core::Dst api_id{};
  raise_for_status(core::make_api_id(suite, api_id));
  return api_id;
}

void check_output_size(const std::size_t output_size) {
  if (output_size > core::xof_max_output_size) {
    raise_for_status(core::Status::limit_exceeded);
  }
}

[[nodiscard]] nanobind::bytes shake256(const nanobind::bytes& data, const std::size_t output_size) {
  check_output_size(output_size);
  Octets output(output_size);
  core::Shake256 state{};
  raise_for_status(core::shake256_absorb(state, view(data)));
  raise_for_status(core::shake256_squeeze(state, output));
  return to_bytes(output);
}

// The same output as shake256, with the input absorbed and the output
// squeezed in pieces of the given size.
[[nodiscard]] nanobind::bytes shake256_in_pieces(const nanobind::bytes& data,
                                                 const std::size_t output_size,
                                                 const std::size_t piece_size) {
  check_output_size(output_size);
  if (piece_size == 0) {
    raise_for_status(core::Status::invalid_length);
  }
  Octets output(output_size);
  core::Shake256 state{};
  const std::span<const std::uint8_t> input = view(data);
  for (std::size_t offset = 0; offset < input.size(); offset += piece_size) {
    const std::size_t size = std::min(piece_size, input.size() - offset);
    raise_for_status(core::shake256_absorb(state, input.subspan(offset, size)));
  }
  const std::span<std::uint8_t> out{output};
  for (std::size_t offset = 0; offset < out.size(); offset += piece_size) {
    const std::size_t size = std::min(piece_size, out.size() - offset);
    raise_for_status(core::shake256_squeeze(state, out.subspan(offset, size)));
  }
  return to_bytes(output);
}

[[nodiscard]] nanobind::bytes expand_message(const int suite, const nanobind::bytes& message,
                                             const nanobind::bytes& dst,
                                             const std::size_t output_size) {
  check_output_size(output_size);
  Octets output(output_size);
  raise_for_status(
      core::expand_message(ciphersuite_from_int(suite), view(message), view(dst), output));
  return to_bytes(output);
}

[[nodiscard]] nanobind::bytes hash_to_scalar(const int suite, const nanobind::bytes& message,
                                             const nanobind::bytes& dst) {
  core::Scalar scalar{};
  raise_for_status(
      core::hash_to_scalar(ciphersuite_from_int(suite), view(message), view(dst), scalar));
  return scalar_bytes(scalar);
}

[[nodiscard]] nanobind::bytes hash_to_curve_g1(const int suite, const nanobind::bytes& message,
                                               const nanobind::bytes& dst) {
  core::G1 point{};
  raise_for_status(
      core::hash_to_curve_g1(ciphersuite_from_int(suite), view(message), view(dst), point));
  core::G1Affine affine{};
  raise_for_status(core::g1_to_affine(point, affine));
  return point_bytes(affine);
}

[[nodiscard]] nanobind::bytes interface_api_id(const int suite) {
  return to_bytes(api_id_of(ciphersuite_from_int(suite)).view());
}

// create_generators(count, api_id), produced in two calls when split is
// between 0 and count, to exercise the cached state.
[[nodiscard]] std::vector<nanobind::bytes> create_generators(const int suite,
                                                             const std::size_t count,
                                                             const std::size_t split) {
  if (count > core::max_generators || split > count) {
    raise_for_status(core::Status::limit_exceeded);
  }
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  const core::Dst api_id = api_id_of(ciphersuite);
  std::vector<core::G1Affine> generators(count);
  const std::span<core::G1Affine> all{generators};
  core::GeneratorState state{};
  raise_for_status(core::create_generators(ciphersuite, api_id.view(), state, all.first(split)));
  raise_for_status(core::create_generators(ciphersuite, api_id.view(), state, all.subspan(split)));
  std::vector<nanobind::bytes> result;
  result.reserve(count);
  std::ranges::transform(generators, std::back_inserter(result),
                         [](const core::G1Affine& generator) { return point_bytes(generator); });
  return result;
}

[[nodiscard]] nanobind::bytes fixed_point_p1(const int suite) {
  core::G1Affine point{};
  raise_for_status(core::fixed_point_p1(ciphersuite_from_int(suite), point));
  return point_bytes(point);
}

[[nodiscard]] nanobind::bytes compute_p1(const int suite) {
  core::G1Affine point{};
  raise_for_status(core::compute_p1(ciphersuite_from_int(suite), point));
  return point_bytes(point);
}

[[nodiscard]] std::vector<nanobind::bytes> messages_to_scalars(
    const int suite, const std::vector<nanobind::bytes>& messages) {
  if (messages.size() > core::max_messages) {
    raise_for_status(core::Status::limit_exceeded);
  }
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  const core::Dst api_id = api_id_of(ciphersuite);
  const std::vector<std::span<const std::uint8_t>> views = views_of(messages);
  std::vector<core::Scalar> scalars(messages.size());
  raise_for_status(core::messages_to_scalars(ciphersuite, api_id.view(), views, scalars));
  std::vector<nanobind::bytes> result;
  result.reserve(scalars.size());
  std::ranges::transform(scalars, std::back_inserter(result),
                         [](const core::Scalar& scalar) { return scalar_bytes(scalar); });
  return result;
}

// The domain and the point B of Sign, which the signature fixtures list as
// trace values.
[[nodiscard]] std::vector<nanobind::bytes> signature_trace(
    const int suite, const nanobind::bytes& public_key, const nanobind::bytes& header,
    const std::vector<nanobind::bytes>& messages) {
  const std::vector<std::span<const std::uint8_t>> views = views_of(messages);
  raise_for_status(core::check_messages(views));
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  const core::Dst api_id = api_id_of(ciphersuite);
  Generators generators;
  raise_for_status(cached_generators(ciphersuite, views.size() + 1, generators));
  const std::span<const core::G1Affine> used = std::span{*generators}.first(views.size() + 1);
  std::vector<core::Scalar> scalars(views.size());
  raise_for_status(core::messages_to_scalars(ciphersuite, api_id.view(), views, scalars));
  Octets scratch(core::signature_scratch_size(views.size(), header.size()));
  core::Scalar domain{};
  raise_for_status(core::calculate_domain(ciphersuite, view(public_key), used, view(header),
                                          api_id.view(), scratch, domain));
  core::G1 b{};
  raise_for_status(core::compute_b(ciphersuite, used, domain, scalars, b));
  core::G1Affine b_affine{};
  raise_for_status(core::g1_to_affine(b, b_affine));
  return {scalar_bytes(domain), point_bytes(b_affine)};
}

// The domain, T1, T2 and the challenge that ProofVerify computes for a
// proof. For a valid proof they are the values ProofGen computed, which the
// proof fixtures list as trace values.
[[nodiscard]] std::vector<nanobind::bytes> proof_trace(
    const int suite, const nanobind::bytes& public_key, const nanobind::bytes& proof,
    const nanobind::bytes& header, const nanobind::bytes& presentation_header,
    const std::vector<nanobind::bytes>& disclosed_messages,
    const std::vector<std::size_t>& disclosed_indexes) {
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  const core::Dst api_id = api_id_of(ciphersuite);
  std::size_t undisclosed = 0;
  raise_for_status(core::proof_undisclosed_count(proof.size(), undisclosed));
  const std::vector<std::span<const std::uint8_t>> views = views_of(disclosed_messages);
  raise_for_status(core::check_messages(views));
  const std::size_t message_count = undisclosed + views.size();
  raise_for_status(core::check_disclosed_indexes(disclosed_indexes, message_count));
  std::vector<core::Scalar> disclosed(views.size());
  std::vector<core::Scalar> commitments(undisclosed);
  std::vector<core::G1Affine> points(message_count + core::t2_extra_terms);
  std::vector<core::Scalar> scalars(message_count + core::t2_extra_terms);
  std::vector<std::uint64_t> msm_scratch(core::g1_msm_scratch_size(points.size()));
  Octets scratch(core::proof_scratch_size(message_count, views.size(), header.size(),
                                          presentation_header.size()));
  const core::ProofVerifyWorkspace workspace{
      .disclosed_scalars = disclosed,
      .commitments = commitments,
      .msm_points = points,
      .msm_scalars = scalars,
      .msm_scratch = msm_scratch,
      .scratch = scratch,
  };
  core::Proof decoded{};
  raise_for_status(core::octets_to_proof(view(proof), decoded, commitments));
  raise_for_status(core::messages_to_scalars(ciphersuite, api_id.view(), views, disclosed));
  Generators generators;
  raise_for_status(cached_generators(ciphersuite, message_count + 1, generators));
  core::ProofInitResult init{};
  raise_for_status(core::proof_verify_init(
      ciphersuite, view(public_key), decoded, std::span{*generators}.first(message_count + 1),
      view(header), disclosed_indexes, api_id.view(), workspace, init));
  core::Scalar challenge{};
  raise_for_status(core::proof_challenge(ciphersuite, init, disclosed_indexes, disclosed,
                                         view(presentation_header), api_id.view(), scratch,
                                         challenge));
  return {
      scalar_bytes(init.domain),
      point_bytes(init.t1),
      point_bytes(init.t2),
      scalar_bytes(challenge),
  };
}

void hook_use_seeded_random(const int suite, const nanobind::bytes& seed,
                            const nanobind::bytes& dst) {
  use_seeded_random(ciphersuite_from_int(suite), view(seed), view(dst));
}

// seeded_random_scalars of the draft's test vector section: the mocked
// replacement for calculate_random_scalars.
[[nodiscard]] std::vector<nanobind::bytes> seeded_random_scalars(const int suite,
                                                                 const nanobind::bytes& seed,
                                                                 const nanobind::bytes& dst,
                                                                 const std::size_t count) {
  if (count == 0 || count > core::xof_max_output_size / core::expand_len) {
    raise_for_status(core::Status::limit_exceeded);
  }
  Octets uniform(count * core::expand_len);
  raise_for_status(
      core::expand_message(ciphersuite_from_int(suite), view(seed), view(dst), uniform));
  const std::span<const std::uint8_t> all{uniform};
  std::vector<nanobind::bytes> result;
  result.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    core::Scalar scalar{};
    raise_for_status(
        core::scalar_from_wide_bytes(all.subspan(i * core::expand_len, core::expand_len), scalar));
    result.push_back(scalar_bytes(scalar));
  }
  return result;
}

// The three decoders, each followed by its encoder. A valid input comes
// back unchanged, an invalid one raises InvalidInputError.
[[nodiscard]] nanobind::bytes recode_public_key(const nanobind::bytes& octets) {
  core::G2Affine point{};
  raise_for_status(core::octets_to_pubkey(view(octets), point));
  std::array<std::uint8_t, core::public_key_size> encoded{};
  raise_for_status(core::pubkey_to_octets(point, encoded));
  return to_bytes(encoded);
}

[[nodiscard]] nanobind::bytes recode_signature(const nanobind::bytes& octets) {
  core::Signature signature{};
  raise_for_status(core::octets_to_signature(view(octets), signature));
  std::array<std::uint8_t, core::signature_size> encoded{};
  raise_for_status(core::signature_to_octets(signature, encoded));
  return to_bytes(encoded);
}

[[nodiscard]] nanobind::bytes recode_proof(const nanobind::bytes& octets) {
  const std::span<const std::uint8_t> input = view(octets);
  std::size_t count = 0;
  raise_for_status(core::proof_undisclosed_count(input.size(), count));
  std::vector<core::Scalar> undisclosed(count);
  core::Proof proof{};
  raise_for_status(core::octets_to_proof(input, proof, undisclosed));
  Octets encoded(input.size());
  raise_for_status(core::proof_to_octets(proof, undisclosed, encoded));
  return to_bytes(encoded);
}

[[nodiscard]] nanobind::bytes default_key_dst(const int suite) {
  core::Dst dst{};
  raise_for_status(core::default_key_dst(ciphersuite_from_int(suite), dst));
  return to_bytes(dst.view());
}

// The limits of the core, for the test that keeps the Python copy in step.
[[nodiscard]] std::map<std::string, std::size_t> limits() {
  return {
      {"MAX_MESSAGES", core::max_messages},
      {"MAX_MESSAGE_SIZE", core::max_message_size},
      {"MAX_HEADER_SIZE", core::max_header_size},
      {"MAX_PRESENTATION_HEADER_SIZE", core::max_presentation_header_size},
      {"MAX_TOTAL_MESSAGE_SIZE", core::max_total_message_size},
      {"MIN_KEY_MATERIAL_SIZE", core::min_key_material_size},
      {"MAX_KEY_MATERIAL_SIZE", core::max_key_material_size},
      {"MAX_KEY_INFO_SIZE", core::max_key_info_size},
      {"MAX_KEY_DST_SIZE", core::max_dst_size},
      {"SECRET_KEY_SIZE", core::secret_key_size},
      {"PUBLIC_KEY_SIZE", core::public_key_size},
      {"SIGNATURE_SIZE", core::signature_size},
      {"PROOF_SIZE_FLOOR", core::proof_size_floor},
      {"SCALAR_SIZE", core::scalar_size},
  };
}

}  // namespace

void register_test_hooks(const nanobind::handle module) {
  nanobind::module_ hooks = nanobind::borrow<nanobind::module_>(module).def_submodule(
      "test_hooks", "Test-only entry points. Absent from release builds.");
  hooks.def("shake256", &shake256);
  hooks.def("shake256_in_pieces", &shake256_in_pieces);
  hooks.def("expand_message", &expand_message);
  hooks.def("hash_to_scalar", &hash_to_scalar);
  hooks.def("hash_to_curve_g1", &hash_to_curve_g1);
  hooks.def("api_id", &interface_api_id);
  hooks.def("create_generators", &create_generators);
  hooks.def("fixed_point_p1", &fixed_point_p1);
  hooks.def("compute_p1", &compute_p1);
  hooks.def("messages_to_scalars", &messages_to_scalars);
  hooks.def("seeded_random_scalars", &seeded_random_scalars);
  hooks.def("signature_trace", &signature_trace);
  hooks.def("proof_trace", &proof_trace);
  hooks.def("use_seeded_random", &hook_use_seeded_random);
  hooks.def("use_os_random", &use_os_random);
  hooks.def("recode_public_key", &recode_public_key);
  hooks.def("recode_signature", &recode_signature);
  hooks.def("recode_proof", &recode_proof);
  hooks.def("default_key_dst", &default_key_dst);
  hooks.def("limits", &limits);
  hooks.def("set_random_failure", &set_random_failure);
}

}  // namespace pybbs::binding
