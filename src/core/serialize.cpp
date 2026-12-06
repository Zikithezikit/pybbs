#include "serialize.hpp"

#include <algorithm>

#include "limits.hpp"

namespace pybbs::core {

namespace {

constexpr std::size_t max_uint_width = 8;
constexpr unsigned bits_per_octet = 8;

// The next size octets of the buffer, or buffer_too_small.
[[nodiscard]] Status reserve(const Writer& writer, const std::size_t size,
                             std::span<std::uint8_t>& out) noexcept {
  if (writer.used > writer.buffer.size()) {
    return Status::internal_error;
  }
  if (size > writer.buffer.size() - writer.used) {
    return Status::buffer_too_small;
  }
  out = writer.buffer.subspan(writer.used, size);
  return Status::ok;
}

}  // namespace

Status write_octets(Writer& writer, const std::span<const std::uint8_t> octets) noexcept {
  if (octets.size() > max_hash_input_size) {
    return Status::limit_exceeded;
  }
  std::span<std::uint8_t> target;
  if (const Status status = reserve(writer, octets.size(), target); !is_ok(status)) {
    return status;
  }
  std::ranges::copy(octets, target.begin());
  writer.used += octets.size();
  return Status::ok;
}

Status write_uint(Writer& writer, const std::uint64_t value, const std::size_t width) noexcept {
  if (width == 0 || width > max_uint_width) {
    return Status::internal_error;
  }
  if (width < max_uint_width && (value >> (bits_per_octet * width)) != 0) {
    return Status::internal_error;
  }
  std::span<std::uint8_t> target;
  if (const Status status = reserve(writer, width, target); !is_ok(status)) {
    return status;
  }
  std::size_t remaining = width;
  for (std::uint8_t& octet : target) {
    --remaining;
    octet = static_cast<std::uint8_t>(value >> (bits_per_octet * remaining));
  }
  writer.used += width;
  return Status::ok;
}

Status write_scalar(Writer& writer, const Scalar& scalar) noexcept {
  std::span<std::uint8_t> target;
  if (const Status status = reserve(writer, scalar_size, target); !is_ok(status)) {
    return status;
  }
  if (const Status status = scalar_to_bytes(scalar, target); !is_ok(status)) {
    return status;
  }
  writer.used += scalar_size;
  return Status::ok;
}

Status write_g1(Writer& writer, const G1Affine& point) noexcept {
  std::span<std::uint8_t> target;
  if (const Status status = reserve(writer, g1_point_size, target); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_to_bytes(point, target); !is_ok(status)) {
    return status;
  }
  writer.used += g1_point_size;
  return Status::ok;
}

Status write_g2(Writer& writer, const G2Affine& point) noexcept {
  std::span<std::uint8_t> target;
  if (const Status status = reserve(writer, g2_point_size, target); !is_ok(status)) {
    return status;
  }
  if (const Status status = g2_to_bytes(point, target); !is_ok(status)) {
    return status;
  }
  writer.used += g2_point_size;
  return Status::ok;
}

}  // namespace pybbs::core
