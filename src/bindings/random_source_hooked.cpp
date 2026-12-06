// The random source of test builds. See random_source.hpp.

#include "random_source.hpp"

#include <atomic>

#include "os_random.hpp"

namespace pybbs::binding {

namespace {

// The only mutable state of the test hooks. It is a function-local static,
// so it exists in test builds only, next to the code that reads it.
[[nodiscard]] std::atomic<bool>& failure_flag() noexcept {
  static std::atomic<bool> flag{false};
  return flag;
}

}  // namespace

core::Status random_bytes(const std::span<std::uint8_t> out) noexcept {
  if (failure_flag().load()) {
    return core::Status::randomness_failure;
  }
  return os_random(out);
}

void set_random_failure(const bool enabled) noexcept {
  failure_flag().store(enabled);
}

}  // namespace pybbs::binding
