// Known-answer tests that run when the Python package is imported.
//
// They are cheap and catch a miscompiled or mislinked build before it signs
// or verifies anything.

#pragma once

#include "status.hpp"

namespace pybbs::core {

// Runs every self-test. Returns self_test_failed if a result is wrong, or
// the status of the operation that failed.
[[nodiscard]] Status run_self_test() noexcept;

}  // namespace pybbs::core
