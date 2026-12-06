// Turns core status codes into the exceptions of pybbs._errors.

#pragma once

#include "core/status.hpp"

namespace pybbs::binding {

// Returns normally for Status::ok. Otherwise raises the matching Python
// exception. The message names the kind of failure and never contains input
// data.
void raise_for_status(core::Status status);

}  // namespace pybbs::binding
