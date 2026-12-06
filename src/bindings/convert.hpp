// Conversions between Python objects and the spans the core works on.

#pragma once

#include <cstdint>
#include <span>

#include <nanobind/nanobind.h>

#include "core/ciphersuite.hpp"

namespace pybbs::binding {

// The octets of a Python bytes object. The view is valid for as long as the
// object is alive. bytes is immutable, so it stays valid without the GIL.
[[nodiscard]] std::span<const std::uint8_t> view(const nanobind::bytes& data);

[[nodiscard]] nanobind::bytes to_bytes(std::span<const std::uint8_t> data);

// The Python package passes the value of its Ciphersuite enum. Raises
// ValueError for any other number.
[[nodiscard]] core::Ciphersuite ciphersuite_from_int(int value);

}  // namespace pybbs::binding
