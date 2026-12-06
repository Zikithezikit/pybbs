// ProofGen and ProofVerify for Python.

#pragma once

#include <nanobind/nanobind.h>

namespace pybbs::binding {

void register_proof_functions(nanobind::module_& module);

}  // namespace pybbs::binding
