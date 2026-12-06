#include "ciphersuite.hpp"

namespace pybbs::core {

namespace {

constexpr std::string_view sha_256_id = "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_";
constexpr std::string_view shake_256_id = "BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_";
// CREATE_GENERATORS_ID || MAP_TO_SCALAR_ID, draft sections 4.1.1 and 4.1.2.
constexpr std::string_view interface_suffix = "H2G_HM2S_";

}  // namespace

Status dst_append(Dst& dst, const std::span<const std::uint8_t> octets) noexcept {
  if (dst.size > max_dst_size) {
    return Status::internal_error;
  }
  if (octets.size() > max_dst_size - dst.size) {
    return Status::limit_exceeded;
  }
  for (const std::uint8_t octet : octets) {
    dst.octets.at(dst.size) = octet;
    ++dst.size;
  }
  return Status::ok;
}

Status dst_append(Dst& dst, const std::string_view text) noexcept {
  if (dst.size > max_dst_size) {
    return Status::internal_error;
  }
  if (text.size() > max_dst_size - dst.size) {
    return Status::limit_exceeded;
  }
  for (const char character : text) {
    dst.octets.at(dst.size) = static_cast<std::uint8_t>(character);
    ++dst.size;
  }
  return Status::ok;
}

Status ciphersuite_id(const Ciphersuite suite, std::string_view& out) noexcept {
  switch (suite) {
    case Ciphersuite::bls12_381_sha_256:
      out = sha_256_id;
      return Status::ok;
    case Ciphersuite::bls12_381_shake_256:
      out = shake_256_id;
      return Status::ok;
  }
  // Reached only by a value that is not an enumerator.
  out = std::string_view{};
  return Status::internal_error;
}

Status make_api_id(const Ciphersuite suite, Dst& out) noexcept {
  std::string_view id;
  if (const Status status = ciphersuite_id(suite, id); !is_ok(status)) {
    return status;
  }
  out = Dst{};
  if (const Status status = dst_append(out, id); !is_ok(status)) {
    return status;
  }
  return dst_append(out, interface_suffix);
}

Status make_dst(const std::span<const std::uint8_t> prefix, const std::string_view suffix,
                Dst& out) noexcept {
  out = Dst{};
  if (const Status status = dst_append(out, prefix); !is_ok(status)) {
    return status;
  }
  return dst_append(out, suffix);
}

}  // namespace pybbs::core
