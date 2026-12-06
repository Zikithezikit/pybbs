// Test-only entry points.
//
// A build with the CMake option PYBBS_TEST_HOOKS compiles test_hooks.cpp,
// which adds the submodule pybbs._native.test_hooks. Every other build
// compiles test_hooks_disabled.cpp, where this function does nothing, so a
// release module has neither the submodule nor the code behind it.

#pragma once

#include <nanobind/nanobind.h>

namespace pybbs::binding {

void register_test_hooks(nanobind::handle module);

}  // namespace pybbs::binding
