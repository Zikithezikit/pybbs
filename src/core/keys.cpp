#include "keys.hpp"

#include <string_view>

#include "hash.hpp"
#include "limits.hpp"
#include "secure.hpp"
#include "serialize.hpp"

namespace pybbs::core {

namespace {

constexpr std::string_view key_dst_suffix = "KEYGEN_DST_";
constexpr std::size_t key_info_length_size = 2;

[[nodiscard]] Status derive_key(const Ciphersuite suite,
                                const std::span<const std::uint8_t> key_material,
                                const std::span<const std::uint8_t> key_info,
                                const std::span<const std::uint8_t> key_dst,
                                const std::span<std::uint8_t> scratch,
                                Scalar& secret_key) noexcept {
  Writer writer{.buffer = scratch};
  if (const Status status = write_octets(writer, key_material); !is_ok(status)) {
    return status;
  }
  if (const Status status = write_uint(writer, key_info.size(), key_info_length_size);
      !is_ok(status)) {
    return status;
  }
  if (const Status status = write_octets(writer, key_info); !is_ok(status)) {
    return status;
  }
  return hash_to_scalar(suite, writer.written(), key_dst, secret_key);
}

}  // namespace

Status default_key_dst(const Ciphersuite suite, Dst& out) noexcept {
  std::string_view id;
  if (const Status status = ciphersuite_id(suite, id); !is_ok(status)) {
    return status;
  }
  out = Dst{};
  if (const Status status = dst_append(out, id); !is_ok(status)) {
    return status;
  }
  return dst_append(out, key_dst_suffix);
}

Status keygen(const Ciphersuite suite, const std::span<const std::uint8_t> key_material,
              const std::span<const std::uint8_t> key_info,
              const std::span<const std::uint8_t> key_dst, const std::span<std::uint8_t> scratch,
              Scalar& secret_key) noexcept {
  if (key_material.size() < min_key_material_size) {
    return Status::invalid_length;
  }
  if (key_material.size() > max_key_material_size || key_info.size() > max_key_info_size) {
    return Status::limit_exceeded;
  }
  if (key_dst.empty()) {
    return Status::invalid_length;
  }
  if (key_dst.size() > max_dst_size) {
    return Status::limit_exceeded;
  }
  if (scratch.size() < keygen_scratch_size(key_material.size(), key_info.size())) {
    return Status::buffer_too_small;
  }
  const Status status = derive_key(suite, key_material, key_info, key_dst, scratch, secret_key);
  secure_wipe(std::as_writable_bytes(scratch));
  if (!is_ok(status)) {
    secure_wipe_object(secret_key);
  }
  return status;
}

Status sk_to_pk(const Scalar& secret_key, G2Affine& public_key) noexcept {
  G2 base{};
  if (const Status status = g2_generator(base); !is_ok(status)) {
    return status;
  }
  // The projective point is as secret as the key until it is normalized.
  Secret<G2> product;
  if (const Status status = g2_mult_ct(base, secret_key, product.get()); !is_ok(status)) {
    return status;
  }
  return g2_to_affine(product.get(), public_key);
}

}  // namespace pybbs::core
