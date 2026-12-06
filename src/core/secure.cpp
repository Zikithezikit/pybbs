#include "secure.hpp"

namespace pybbs::core {

void secure_wipe(const std::span<std::byte> data) noexcept {
  const std::span<volatile std::byte> sink{data};
  for (volatile std::byte& octet : sink) {
    // An explicit loop on purpose: a library may turn std::fill into memset,
    // which does not have to honour volatile.
    // cppcheck-suppress useStlAlgorithm
    octet = std::byte{0};
  }
}

}  // namespace pybbs::core
