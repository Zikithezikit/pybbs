// Conversions between Python objects and the spans the core works on.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <nanobind/nanobind.h>

#include "core/ciphersuite.hpp"
#include "core/secure.hpp"

namespace pybbs::binding {

// The octets of a Python bytes object. The view is valid for as long as the
// object is alive. bytes is immutable, so reading it without the GIL is safe
// while the caller holds a reference.
[[nodiscard]] std::span<const std::uint8_t> view(const nanobind::bytes& data);

[[nodiscard]] nanobind::bytes to_bytes(std::span<const std::uint8_t> data);

// The octets of each message. The vector of bytes objects keeps them alive.
[[nodiscard]] std::vector<std::span<const std::uint8_t>> views_of(
    const std::vector<nanobind::bytes>& messages);

// Reads a list of disclosed indexes. Raises TypeError for an item that is
// not an int, or is a bool. Returns false, with out incomplete, for a list
// longer than max_messages and for an index that is negative or does not
// fit: the caller treats both as invalid indexes.
[[nodiscard]] bool read_indexes(const nanobind::list& list, std::vector<std::size_t>& out);

// The Python package passes the value of its Ciphersuite enum. Raises
// ValueError for any other number.
[[nodiscard]] core::Ciphersuite ciphersuite_from_int(int value);

// A buffer for secret values. It is wiped when it is destroyed and cannot be
// copied.
template <typename T>
class SecretBuffer {
 public:
  explicit SecretBuffer(const std::size_t size) : values_(size) {
  }
  ~SecretBuffer() {
    core::secure_wipe(std::as_writable_bytes(std::span<T>{values_}));
  }
  SecretBuffer(const SecretBuffer&) = delete;
  SecretBuffer& operator=(const SecretBuffer&) = delete;
  SecretBuffer(SecretBuffer&&) noexcept = default;
  SecretBuffer& operator=(SecretBuffer&&) = delete;

  // cppcheck-suppress functionConst ; hands out write access to the buffer
  [[nodiscard]] std::span<T> span() noexcept {
    return values_;
  }
  [[nodiscard]] std::span<const T> span() const noexcept {
    return values_;
  }

 private:
  std::vector<T> values_;
};

using SecretOctets = SecretBuffer<std::uint8_t>;

// Copies a secret input. It may be bytes or bytearray, so that a caller can
// wipe their own copy afterwards. Raises TypeError for any other type and
// InvalidInputError if it is longer than max_size.
[[nodiscard]] SecretOctets copy_secret(nanobind::handle value, std::size_t max_size);

}  // namespace pybbs::binding
