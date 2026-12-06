#include "random_source.hpp"

#include "os_random.hpp"

namespace pybbs::binding {

core::Status random_bytes(const std::span<std::uint8_t> out) noexcept {
  return os_random(out);
}

}  // namespace pybbs::binding
