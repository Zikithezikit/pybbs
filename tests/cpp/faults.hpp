// Control of the fault-injecting declassify in declassify_faults.cpp, which
// the fault tests link in place of the shipped one.

#pragma once

#include <cstddef>

namespace pybbs::core::testing {

// From now on, the check with this number, counted from 1, gives the wrong
// answer. 0 lets every check give the right one. Either way the count starts
// again.
void fail_check(std::size_t number) noexcept;

// The number of checks that went through declassify since the last call to
// fail_check.
[[nodiscard]] std::size_t checks_seen() noexcept;

}  // namespace pybbs::core::testing
