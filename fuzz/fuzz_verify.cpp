// Verify of both suites on structured input, in the layout described in
// structured.hpp. The seeds are the signature fixtures, so mutations reach
// the pairing.

#include <cstddef>
#include <cstdint>

#include "core/status.hpp"
#include "fuzz_input.hpp"
#include "structured.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace pybbs;
  fuzz::VerifyInput in;
  if (!fuzz::read_verify_input(fuzz::input(data, size), in)) {
    return 0;
  }
  const core::Status status = fuzz::call_verify(in);
  // Every well-sized input is either accepted or refused for a reason that
  // belongs to the input, never for a reason that points at a bug.
  fuzz::require(status == core::Status::ok || status == core::Status::verification_failed ||
                status == core::Status::invalid_point || status == core::Status::invalid_scalar);
  return 0;
}
