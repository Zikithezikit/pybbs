// The pybbs._native extension module.
//
// This is the only code that touches Python objects. It copies inputs into
// buffers it owns, releases the GIL around the core call and turns the
// returned status into a result or an exception.

#include <nanobind/nanobind.h>

#include "core/selftest.hpp"
#include "core/status.hpp"
#include "errors.hpp"
#include "keys.hpp"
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
  pybbs::binding::register_test_hooks(module);
}
