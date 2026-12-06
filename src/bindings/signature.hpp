// Sign and Verify for Python.

#pragma once

#include <nanobind/nanobind.h>

namespace pybbs::binding {

void register_signature_functions(nanobind::module_& module);

}  // namespace pybbs::binding
