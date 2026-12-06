#include "signature.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <nanobind/stl/vector.h>

#include "convert.hpp"
#include "core/blst_adapter.hpp"
#include "core/limits.hpp"
#include "core/signature.hpp"
#include "core/status.hpp"
#include "errors.hpp"
#include "generator_cache.hpp"

namespace pybbs::binding {

namespace {

using Messages = std::vector<std::span<const std::uint8_t>>;

// The checks that decide how much memory a call takes. They run before
// anything is allocated for it.
[[nodiscard]] core::Status check_sizes(const std::span<const std::uint8_t> header,
                                       const Messages& messages) noexcept {
  if (header.size() > core::max_header_size) {
    return core::Status::limit_exceeded;
  }
  return core::check_messages(messages);
}

[[nodiscard]] nanobind::bytes sign(const int suite, const nanobind::handle secret_key,
                                   const nanobind::bytes& public_key, const nanobind::bytes& header,
                                   const std::vector<nanobind::bytes>& messages) {
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  const SecretOctets key = copy_secret(secret_key, core::secret_key_size);
  const std::span<const std::uint8_t> header_octets = view(header);
  const Messages views = views_of(messages);
  raise_for_status(check_sizes(header_octets, views));

  SecretBuffer<core::Scalar> scalars{views.size()};
  SecretOctets scratch{core::signature_scratch_size(views.size(), header_octets.size())};
  std::array<std::uint8_t, core::signature_size> signature{};
  core::Status status = core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    Generators generators;
    status = cached_generators(ciphersuite, views.size() + 1, generators);
    if (core::is_ok(status)) {
      status = core::sign(ciphersuite, key.span(), view(public_key),
                          std::span{*generators}.first(views.size() + 1), header_octets, views,
                          scalars.span(), scratch.span(), signature);
    }
  }
  raise_for_status(status);
  return to_bytes(signature);
}

// Every reason for INVALID gives False. Only a wrong argument type raises.
[[nodiscard]] bool verify(const int suite, const nanobind::bytes& public_key,
                          const nanobind::bytes& signature, const nanobind::bytes& header,
                          const std::vector<nanobind::bytes>& messages) {
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  const std::span<const std::uint8_t> header_octets = view(header);
  const Messages views = views_of(messages);
  if (public_key.size() != core::public_key_size || signature.size() != core::signature_size ||
      !core::is_ok(check_sizes(header_octets, views))) {
    return false;
  }

  SecretBuffer<core::Scalar> scalars{views.size()};
  std::vector<std::uint8_t> scratch(
      core::signature_scratch_size(views.size(), header_octets.size()));
  core::Status status = core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    Generators generators;
    status = cached_generators(ciphersuite, views.size() + 1, generators);
    if (core::is_ok(status)) {
      status = core::verify(ciphersuite, view(public_key), view(signature),
                            std::span{*generators}.first(views.size() + 1), header_octets, views,
                            scalars.span(), scratch);
    }
  }
  return core::is_ok(status);
}

}  // namespace

void register_signature_functions(nanobind::module_& module) {
  module.def("sign", &sign,
             nanobind::sig("def sign(suite: int, secret_key: bytes | bytearray, "
                           "public_key: bytes, header: bytes, "
                           "messages: collections.abc.Sequence[bytes], /) -> bytes"),
             "Sign of the draft. Raises for every input it does not accept.");
  module.def("verify", &verify,
             nanobind::sig("def verify(suite: int, public_key: bytes, signature: bytes, "
                           "header: bytes, messages: collections.abc.Sequence[bytes], /) "
                           "-> bool"),
             "Verify of the draft. Returns False for every input it does not accept.");
}

}  // namespace pybbs::binding
