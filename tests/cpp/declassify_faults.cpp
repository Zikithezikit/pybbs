// A declassify that can make one check fail, for the fault tests.
//
// Every check of a secret scalar or point in the core goes through
// declassify (see core/declassify.hpp), so flipping its result is the same as
// that check failing. The fault tests use it to reach the error paths that no
// valid input can.

#include <cstddef>
#include <cstdint>
#include <span>

#include "core/declassify.hpp"
#include "faults.hpp"

namespace pybbs::core {

namespace {

struct FaultState {
  std::size_t seen = 0;
  std::size_t fail_at = 0;
};

FaultState& fault_state() noexcept {
  static FaultState state;
  return state;
}

}  // namespace

bool declassify(const bool value) noexcept {
  FaultState& state = fault_state();
  ++state.seen;
  return state.seen == state.fail_at ? !value : value;
}

void declassify(const std::span<const std::uint8_t> /*octets*/) noexcept {
}

namespace testing {

void fail_check(const std::size_t number) noexcept {
  fault_state() = FaultState{.seen = 0, .fail_at = number};
}

std::size_t checks_seen() noexcept {
  return fault_state().seen;
}

}  // namespace testing

}  // namespace pybbs::core
