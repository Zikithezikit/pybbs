// The generators of the BBS Signatures Interface, kept between calls.
//
// create_generators is deterministic and costs one hash-to-curve per
// generator, so each ciphersuite keeps the longest list any call has asked
// for.

#pragma once

#include <cstddef>
#include <memory>
#include <vector>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/status.hpp"

namespace pybbs::binding {

// A list that is never modified after it is published. A caller keeps its
// own reference, so a list stays valid while another thread replaces it
// with a longer one.
using Generators = std::shared_ptr<const std::vector<core::G1Affine>>;

// Sets out to a list of at least count generators: Q_1, H_1, H_2 and so on.
// Computes the missing ones under a lock. Call it without the GIL: a thread
// that waits for the lock must not keep the interpreter from running.
[[nodiscard]] core::Status cached_generators(core::Ciphersuite suite, std::size_t count,
                                             Generators& out);

}  // namespace pybbs::binding
