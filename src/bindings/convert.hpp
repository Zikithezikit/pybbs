// Conversions between Python objects and the spans the core works on.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <nanobind/nanobind.h>

#include "core/ciphersuite.hpp"

namespace pybbs::binding {

// The octets of a Python bytes object. The view is valid for as long as the
// object is alive. bytes is immutable, so reading it without the GIL is safe
// while the caller holds a reference.
[[nodiscard]] std::span<const std::uint8_t> view(const nanobind::bytes& data);

[[nodiscard]] nanobind::bytes to_bytes(std::span<const std::uint8_t> data);

// The Python package passes the value of its Ciphersuite enum. Raises
// ValueError for any other number.
[[nodiscard]] core::Ciphersuite ciphersuite_from_int(int value);

// A buffer for secret octets. It is wiped when it is destroyed and cannot be
// copied.
class SecretOctets {
 public:
  explicit SecretOctets(std::size_t size);
  ~SecretOctets();
  SecretOctets(const SecretOctets&) = delete;
  SecretOctets& operator=(const SecretOctets&) = delete;
  SecretOctets(SecretOctets&&) noexcept = default;
  SecretOctets& operator=(SecretOctets&&) = delete;

  [[nodiscard]] std::span<std::uint8_t> span() noexcept;
  [[nodiscard]] std::span<const std::uint8_t> span() const noexcept;

 private:
  std::vector<std::uint8_t> octets_;
};

// Copies a secret input. It may be bytes or bytearray, so that a caller can
// wipe their own copy afterwards. Raises TypeError for any other type and
// InvalidInputError if it is longer than max_size.
[[nodiscard]] SecretOctets copy_secret(nanobind::handle value, std::size_t max_size);

}  // namespace pybbs::binding
