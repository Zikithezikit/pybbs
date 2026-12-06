// KeyGen, SkToPk and generate_secret_key for Python.

#pragma once

#include <nanobind/nanobind.h>

namespace pybbs::binding {

void register_key_functions(nanobind::module_& module);

}  // namespace pybbs::binding
