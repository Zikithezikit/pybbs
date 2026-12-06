#include "test_hooks.hpp"

namespace pybbs::binding {

void register_test_hooks(const nanobind::handle module) {
  // A release build adds nothing to the module.
  static_cast<void>(module);
}

}  // namespace pybbs::binding
