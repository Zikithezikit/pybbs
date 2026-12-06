// Writing octet strings into a buffer the caller provides.
//
// This is the draft's serialize operation (section 4.2.5.1), element by
// element, plus raw octets for the hash inputs that are concatenations.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "blst_adapter.hpp"
#include "status.hpp"

namespace pybbs::core {

struct Writer {
  std::span<std::uint8_t> buffer;
  std::size_t used = 0;

  [[nodiscard]] std::span<const std::uint8_t> written() const noexcept {
    return buffer.first(used <= buffer.size() ? used : 0);
  }
};

// Every function appends to the buffer and fails with buffer_too_small,
// writing nothing, if the element does not fit.

[[nodiscard]] Status write_octets(Writer& writer, std::span<const std::uint8_t> octets) noexcept;

// I2OSP(value, width) for a width from 1 to 8. Fails with internal_error if
// the value needs more than width octets.
[[nodiscard]] Status write_uint(Writer& writer, std::uint64_t value, std::size_t width) noexcept;

[[nodiscard]] Status write_scalar(Writer& writer, const Scalar& scalar) noexcept;
[[nodiscard]] Status write_g1(Writer& writer, const G1Affine& point) noexcept;
[[nodiscard]] Status write_g2(Writer& writer, const G2Affine& point) noexcept;

}  // namespace pybbs::core
