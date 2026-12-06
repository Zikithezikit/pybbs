#include "hash.hpp"

#include <array>
#include <cstddef>

#include "keccak.hpp"
#include "limits.hpp"
#include "secure.hpp"

namespace pybbs::core {

namespace {

// RFC 9380 section 5.2 with L = 64: two field elements need 128 octets.
constexpr std::size_t hash_to_curve_uniform_size = 128;
constexpr std::string_view map_to_scalar_suffix = "MAP_MSG_TO_SCALAR_AS_HASH_";

// RFC 9380 section 5.3.2:
// SHAKE-256(message || I2OSP(len(out), 2) || dst || I2OSP(len(dst), 1)).
[[nodiscard]] Status expand_message_xof(const std::span<const std::uint8_t> message,
                                        const std::span<const std::uint8_t> dst,
                                        const std::span<std::uint8_t> out) noexcept {
  if (out.size() > xof_max_output_size || dst.size() > max_dst_size) {
    return Status::limit_exceeded;
  }
  const std::array<std::uint8_t, 2> output_size{
      static_cast<std::uint8_t>(out.size() >> 8U),
      static_cast<std::uint8_t>(out.size() & 0xffU),
  };
  const std::array<std::uint8_t, 1> dst_size{static_cast<std::uint8_t>(dst.size())};
  // The message can hold a secret key.
  Secret<Shake256> state;
  if (const Status status = shake256_absorb(state.get(), message); !is_ok(status)) {
    return status;
  }
  if (const Status status = shake256_absorb(state.get(), output_size); !is_ok(status)) {
    return status;
  }
  if (const Status status = shake256_absorb(state.get(), dst); !is_ok(status)) {
    return status;
  }
  if (const Status status = shake256_absorb(state.get(), dst_size); !is_ok(status)) {
    return status;
  }
  return shake256_squeeze(state.get(), out);
}

// The suite of draft appendix A.1: expand_message_xof to 128 octets, then
// the same field reduction and map as the SHA-256 suite.
[[nodiscard]] Status hash_to_g1_xof_shake256(const std::span<const std::uint8_t> message,
                                             const std::span<const std::uint8_t> dst,
                                             G1& out) noexcept {
  std::array<std::uint8_t, hash_to_curve_uniform_size> uniform{};
  if (const Status status = expand_message_xof(message, dst, uniform); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_from_uniform_bytes(uniform, out); !is_ok(status)) {
    // Only the identity gets here.
    return Status::internal_error;
  }
  return Status::ok;
}

}  // namespace

Status expand_message(const Ciphersuite suite, const std::span<const std::uint8_t> message,
                      const std::span<const std::uint8_t> dst,
                      const std::span<std::uint8_t> out) noexcept {
  if (dst.size() > max_dst_size || message.size() > max_hash_input_size) {
    return Status::limit_exceeded;
  }
  // RFC 9380 section 3.1: a tag has nonzero length.
  if (out.empty() || dst.empty()) {
    return Status::invalid_length;
  }
  switch (suite) {
    case Ciphersuite::bls12_381_sha_256:
      return expand_message_xmd_sha256(message, dst, out);
    case Ciphersuite::bls12_381_shake_256:
      return expand_message_xof(message, dst, out);
  }
  return Status::internal_error;
}

Status hash_to_scalar(const Ciphersuite suite, const std::span<const std::uint8_t> message,
                      const std::span<const std::uint8_t> dst, Scalar& out) noexcept {
  Secret<std::array<std::uint8_t, expand_len>> uniform;
  if (const Status status = expand_message(suite, message, dst, uniform.get()); !is_ok(status)) {
    return status;
  }
  if (const Status status = scalar_from_wide_bytes(uniform.get(), out); !is_ok(status)) {
    // Only a result of zero gets here.
    return Status::internal_error;
  }
  return Status::ok;
}

Status hash_to_curve_g1(const Ciphersuite suite, const std::span<const std::uint8_t> message,
                        const std::span<const std::uint8_t> dst, G1& out) noexcept {
  if (dst.size() > max_dst_size || message.size() > max_hash_input_size) {
    return Status::limit_exceeded;
  }
  if (dst.empty()) {
    return Status::invalid_length;
  }
  switch (suite) {
    case Ciphersuite::bls12_381_sha_256:
      return hash_to_g1_xmd_sha256(message, dst, out);
    case Ciphersuite::bls12_381_shake_256:
      return hash_to_g1_xof_shake256(message, dst, out);
  }
  return Status::internal_error;
}

Status messages_to_scalars(const Ciphersuite suite, const std::span<const std::uint8_t> api_id,
                           const std::span<const std::span<const std::uint8_t>> messages,
                           const std::span<Scalar> out) noexcept {
  if (messages.size() > max_messages) {
    return Status::limit_exceeded;
  }
  if (messages.size() != out.size()) {
    return Status::invalid_length;
  }
  Dst map_dst{};
  if (const Status status = make_dst(api_id, map_to_scalar_suffix, map_dst); !is_ok(status)) {
    return status;
  }
  auto scalar = out.begin();
  for (const std::span<const std::uint8_t> message : messages) {
    if (message.size() > max_message_size) {
      return Status::limit_exceeded;
    }
    if (const Status status = hash_to_scalar(suite, message, map_dst.view(), *scalar);
        !is_ok(status)) {
      return status;
    }
    ++scalar;
  }
  return Status::ok;
}

}  // namespace pybbs::core
