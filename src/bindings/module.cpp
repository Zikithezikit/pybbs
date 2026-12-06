// The pybbs._native extension module.
//
// This is the only code that touches Python objects. It reads bytes inputs
// in place, which is safe because they are immutable and the call holds a
// reference. Secret inputs may be bytearray and are copied into a buffer
// that is wiped. The GIL is released around the core call, and the returned
// status becomes a result or an exception.

#include <nanobind/nanobind.h>

#include "core/selftest.hpp"
#include "core/status.hpp"
#include "errors.hpp"
#include "keys.hpp"
#include "proof.hpp"
#include "signature.hpp"
#include "test_hooks.hpp"

namespace {

void self_test() {
  pybbs::core::Status status = pybbs::core::Status::internal_error;
  {
    const nanobind::gil_scoped_release release;
    status = pybbs::core::run_self_test();
  }
  pybbs::binding::raise_for_status(status);
}

}  // namespace

NB_MODULE(_native, module) {
  module.doc() = "Native core of pybbs. Use the functions of the pybbs package instead.";
  module.def("self_test", &self_test,
             "Run the known-answer self-tests. Raises SelfTestError if one fails.");
  pybbs::binding::register_key_functions(module);
  pybbs::binding::register_signature_functions(module);
  pybbs::binding::register_proof_functions(module);
  pybbs::binding::register_test_hooks(module);
}
