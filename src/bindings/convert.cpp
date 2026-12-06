#include "convert.hpp"

namespace pybbs::binding {

std::span<const std::uint8_t> view(const nanobind::bytes& data) {
  const void* const octets = data.data();
  if (octets == nullptr) {
    throw nanobind::python_error();
  }
  return std::span<const std::uint8_t>{static_cast<const std::uint8_t*>(octets), data.size()};
}

nanobind::bytes to_bytes(const std::span<const std::uint8_t> data) {
  return nanobind::bytes{data.data(), data.size()};
}

core::Ciphersuite ciphersuite_from_int(const int value) {
  switch (value) {
    case static_cast<int>(core::Ciphersuite::bls12_381_sha_256):
      return core::Ciphersuite::bls12_381_sha_256;
    case static_cast<int>(core::Ciphersuite::bls12_381_shake_256):
      return core::Ciphersuite::bls12_381_shake_256;
    default:
      throw nanobind::value_error("unknown ciphersuite");
  }
}

}  // namespace pybbs::binding
