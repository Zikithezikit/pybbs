// The random source of test builds. See random_source.hpp.

#include "random_source.hpp"

#include <atomic>
#include <mutex>
#include <vector>

#include "core/hash.hpp"
#include "os_random.hpp"

namespace pybbs::binding {

namespace {

// The mutable state of the test hooks. The function-local statics exist in
// test builds only, next to the code that reads them.
[[nodiscard]] std::atomic<bool>& failure_flag() noexcept {
  static std::atomic<bool> flag{false};
  return flag;
}

struct Seed {
  std::mutex mutex;
  bool enabled = false;
  core::Ciphersuite suite = core::Ciphersuite::bls12_381_sha_256;
  std::vector<std::uint8_t> seed;
  std::vector<std::uint8_t> dst;
};

[[nodiscard]] Seed& seed_state() noexcept {
  static Seed state;
  return state;
}

}  // namespace

core::Status random_bytes(const std::span<std::uint8_t> out) noexcept {
  if (failure_flag().load()) {
    return core::Status::randomness_failure;
  }
  Seed& state = seed_state();
  const std::scoped_lock lock{state.mutex};
  if (state.enabled) {
    return core::expand_message(state.suite, state.seed, state.dst, out);
  }
  return os_random(out);
}

void set_random_failure(const bool enabled) noexcept {
  failure_flag().store(enabled);
}

void use_seeded_random(const core::Ciphersuite suite, const std::span<const std::uint8_t> seed,
                       const std::span<const std::uint8_t> dst) {
  Seed& state = seed_state();
  const std::scoped_lock lock{state.mutex};
  state.suite = suite;
  state.seed.assign(seed.begin(), seed.end());
  state.dst.assign(dst.begin(), dst.end());
  state.enabled = true;
}

void use_os_random() {
  Seed& state = seed_state();
  const std::scoped_lock lock{state.mutex};
  state.enabled = false;
}

}  // namespace pybbs::binding
