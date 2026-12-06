#include "codec.hpp"

#include "limits.hpp"
#include "serialize.hpp"

namespace pybbs::core {

namespace {

// Reads the next scalar of in at offset and advances offset.
[[nodiscard]] Status read_scalar(const std::span<const std::uint8_t> in, std::size_t& offset,
                                 Scalar& out) noexcept {
  if (offset > in.size() || in.size() - offset < scalar_size) {
    return Status::invalid_length;
  }
  if (const Status status = scalar_from_bytes(in.subspan(offset, scalar_size), out);
      !is_ok(status)) {
    return status;
  }
  offset += scalar_size;
  return Status::ok;
}

// The same for a point of G1.
[[nodiscard]] Status read_g1(const std::span<const std::uint8_t> in, std::size_t& offset,
                             G1Affine& out) noexcept {
  if (offset > in.size() || in.size() - offset < g1_point_size) {
    return Status::invalid_length;
  }
  if (const Status status = g1_from_bytes(in.subspan(offset, g1_point_size), out); !is_ok(status)) {
    return status;
  }
  offset += g1_point_size;
  return Status::ok;
}

}  // namespace

Status octets_to_pubkey(const std::span<const std::uint8_t> in, G2Affine& out) noexcept {
  if (in.size() != public_key_size) {
    return Status::invalid_length;
  }
  return g2_from_bytes(in, out);
}

Status pubkey_to_octets(const G2Affine& point, const std::span<std::uint8_t> out) noexcept {
  if (out.size() != public_key_size) {
    return Status::invalid_length;
  }
  return g2_to_bytes(point, out);
}

Status octets_to_signature(const std::span<const std::uint8_t> in, Signature& out) noexcept {
  if (in.size() != signature_size) {
    return Status::invalid_length;
  }
  std::size_t offset = 0;
  if (const Status status = read_g1(in, offset, out.a); !is_ok(status)) {
    return status;
  }
  return read_scalar(in, offset, out.e);
}

Status signature_to_octets(const Signature& signature, const std::span<std::uint8_t> out) noexcept {
  if (out.size() != signature_size) {
    return Status::invalid_length;
  }
  Writer writer{.buffer = out};
  if (const Status status = write_g1(writer, signature.a); !is_ok(status)) {
    return status;
  }
  return write_scalar(writer, signature.e);
}

Status proof_undisclosed_count(const std::size_t octet_count, std::size_t& count) noexcept {
  count = 0;
  if (octet_count < proof_size_floor || (octet_count - proof_size_floor) % scalar_size != 0) {
    return Status::invalid_length;
  }
  if (octet_count > max_proof_size) {
    return Status::limit_exceeded;
  }
  count = (octet_count - proof_size_floor) / scalar_size;
  return Status::ok;
}

Status proof_size(const std::size_t undisclosed_count, std::size_t& size) noexcept {
  size = 0;
  if (undisclosed_count > max_messages) {
    return Status::limit_exceeded;
  }
  size = proof_size_floor + (undisclosed_count * scalar_size);
  return Status::ok;
}

Status octets_to_proof(const std::span<const std::uint8_t> in, Proof& out,
                       const std::span<Scalar> undisclosed) noexcept {
  std::size_t count = 0;
  if (const Status status = proof_undisclosed_count(in.size(), count); !is_ok(status)) {
    return status;
  }
  if (undisclosed.size() != count) {
    return Status::buffer_too_small;
  }
  std::size_t offset = 0;
  Status status = read_g1(in, offset, out.a_bar);
  status = is_ok(status) ? read_g1(in, offset, out.b_bar) : status;
  status = is_ok(status) ? read_g1(in, offset, out.d) : status;
  status = is_ok(status) ? read_scalar(in, offset, out.e_hat) : status;
  status = is_ok(status) ? read_scalar(in, offset, out.r1_hat) : status;
  status = is_ok(status) ? read_scalar(in, offset, out.r3_hat) : status;
  if (!is_ok(status)) {
    return status;
  }
  for (Scalar& scalar : undisclosed) {
    if (const Status read = read_scalar(in, offset, scalar); !is_ok(read)) {
      return read;
    }
  }
  if (const Status read = read_scalar(in, offset, out.challenge); !is_ok(read)) {
    return read;
  }
  if (offset != in.size()) {
    return Status::internal_error;
  }
  return Status::ok;
}

Status proof_to_octets(const Proof& proof, const std::span<const Scalar> undisclosed,
                       const std::span<std::uint8_t> out) noexcept {
  std::size_t size = 0;
  if (const Status status = proof_size(undisclosed.size(), size); !is_ok(status)) {
    return status;
  }
  if (out.size() != size) {
    return Status::invalid_length;
  }
  Writer writer{.buffer = out};
  Status status = write_g1(writer, proof.a_bar);
  status = is_ok(status) ? write_g1(writer, proof.b_bar) : status;
  status = is_ok(status) ? write_g1(writer, proof.d) : status;
  status = is_ok(status) ? write_scalar(writer, proof.e_hat) : status;
  status = is_ok(status) ? write_scalar(writer, proof.r1_hat) : status;
  status = is_ok(status) ? write_scalar(writer, proof.r3_hat) : status;
  if (!is_ok(status)) {
    return status;
  }
  for (const Scalar& scalar : undisclosed) {
    if (const Status written = write_scalar(writer, scalar); !is_ok(written)) {
      return written;
    }
  }
  return write_scalar(writer, proof.challenge);
}

}  // namespace pybbs::core
