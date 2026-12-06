#include "keys.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>

#include <nanobind/stl/optional.h>

#include "convert.hpp"
#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/secure.hpp"
#include "core/status.hpp"
#include "errors.hpp"
#include "random_source.hpp"

namespace pybbs::binding {

namespace {

using SecretKeyOctets = std::array<std::uint8_t, core::secret_key_size>;

// KeyGen followed by the encoding of the secret key. Runs without the GIL.
[[nodiscard]] core::Status derive_secret_key(
    const core::Ciphersuite suite, const std::span<const std::uint8_t> key_material,
    const std::span<const std::uint8_t> key_info, const std::span<const std::uint8_t> key_dst,
    const std::span<std::uint8_t> scratch,
    const std::span<std::uint8_t, core::secret_key_size> out) noexcept {
  core::Secret<core::Scalar> secret_key;
  if (const core::Status status =
          core::keygen(suite, key_material, key_info, key_dst, scratch, secret_key.get());
      !core::is_ok(status)) {
    return status;
  }
  return core::scalar_to_bytes(secret_key.get(), out);
}

[[nodiscard]] nanobind::bytes keygen(const int suite, const nanobind::handle key_material,
                                     const nanobind::bytes& key_info,
                                     const std::optional<nanobind::bytes>& key_dst) {
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  const SecretOctets material = copy_secret(key_material, core::max_key_material_size);
  const std::span<const std::uint8_t> info = view(key_info);
  if (info.size() > core::max_key_info_size) {
    raise_for_status(core::Status::limit_exceeded);
  }
  core::Dst default_dst{};
  raise_for_status(core::default_key_dst(ciphersuite, default_dst));
  const std::span<const std::uint8_t> dst = key_dst ? view(*key_dst) : default_dst.view();

  SecretOctets scratch{core::keygen_scratch_size(material.span().size(), info.size())};
  core::Secret<SecretKeyOctets> encoded;
  core::Status status = core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    status =
        derive_secret_key(ciphersuite, material.span(), info, dst, scratch.span(), encoded.get());
  }
  raise_for_status(status);
  return to_bytes(encoded.get());
}

[[nodiscard]] nanobind::bytes generate_secret_key(const int suite) {
  const core::Ciphersuite ciphersuite = ciphersuite_from_int(suite);
  core::Dst dst{};
  raise_for_status(core::default_key_dst(ciphersuite, dst));

  core::Secret<std::array<std::uint8_t, core::min_key_material_size>> material;
  SecretOctets scratch{core::keygen_scratch_size(core::min_key_material_size, 0)};
  core::Secret<SecretKeyOctets> encoded;
  core::Status status = core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    status = random_bytes(material.get());
    if (core::is_ok(status)) {
      status = derive_secret_key(ciphersuite, material.get(), {}, dst.view(), scratch.span(),
                                 encoded.get());
    }
  }
  raise_for_status(status);
  return to_bytes(encoded.get());
}

// SkToPk followed by the encoding of the public key. Runs without the GIL.
[[nodiscard]] core::Status derive_public_key(
    const std::span<const std::uint8_t> secret_key,
    const std::span<std::uint8_t, core::public_key_size> out) noexcept {
  core::Secret<core::Scalar> scalar;
  if (const core::Status status = core::scalar_from_bytes(secret_key, scalar.get());
      !core::is_ok(status)) {
    return status;
  }
  core::G2Affine public_key{};
  if (const core::Status status = core::sk_to_pk(scalar.get(), public_key); !core::is_ok(status)) {
    return status;
  }
  return core::pubkey_to_octets(public_key, out);
}

[[nodiscard]] nanobind::bytes sk_to_pk(const nanobind::handle secret_key) {
  const SecretOctets key = copy_secret(secret_key, core::secret_key_size);
  std::array<std::uint8_t, core::public_key_size> encoded{};
  core::Status status = core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    status = derive_public_key(key.span(), encoded);
  }
  raise_for_status(status);
  return to_bytes(encoded);
}

// octets_to_pubkey, for a PublicKey that is checked once, when it is made.
void check_public_key(const nanobind::bytes& public_key) {
  const std::span<const std::uint8_t> octets = view(public_key);
  core::Status status = core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    core::G2Affine point{};
    status = core::octets_to_pubkey(octets, point);
  }
  raise_for_status(status);
}

}  // namespace

void register_key_functions(nanobind::module_& module) {
  module.def("keygen", &keygen,
             nanobind::sig("def keygen(suite: int, key_material: bytes | bytearray, "
                           "key_info: bytes, key_dst: bytes | None, /) -> bytes"),
             "KeyGen of the draft. Returns the 32-octet secret key.");
  module.def("generate_secret_key", &generate_secret_key,
             nanobind::sig("def generate_secret_key(suite: int, /) -> bytes"),
             "KeyGen on 32 fresh octets from the operating system.");
  module.def("sk_to_pk", &sk_to_pk,
             nanobind::sig("def sk_to_pk(secret_key: bytes | bytearray, /) -> bytes"),
             "SkToPk of the draft. Returns the 96-octet public key.");
  module.def("check_public_key", &check_public_key,
             nanobind::sig("def check_public_key(public_key: bytes, /) -> None"),
             "Raises InvalidInputError unless public_key is a valid encoded public key.");
}

}  // namespace pybbs::binding
