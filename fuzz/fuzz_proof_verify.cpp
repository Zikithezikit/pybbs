// ProofVerify of both suites on structured input, in the layout described in
// structured.hpp. The seeds are the proof fixtures, so mutations reach the
// multi-scalar multiplications and the pairing.

#include <cstddef>
#include <cstdint>

#include "core/codec.hpp"
#include "core/status.hpp"
#include "fuzz_input.hpp"
#include "structured.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace pybbs;
  fuzz::ProofVerifyInput in;
  if (!fuzz::read_proof_verify_input(fuzz::input(data, size), in)) {
    return 0;
  }
  std::size_t undisclosed = 0;
  const bool length_ok = core::is_ok(core::proof_undisclosed_count(in.proof.size(), undisclosed));
  if (undisclosed + in.messages.size() > fuzz::max_messages) {
    return 0;
  }
  const core::Status status = fuzz::call_proof_verify(in, undisclosed);
  // A proof of the wrong length fails on that alone. Any other input is
  // accepted or refused for a reason that belongs to the input, never for a
  // reason that points at a bug.
  if (!length_ok) {
    fuzz::require(status == core::Status::invalid_length);
    return 0;
  }
  fuzz::require(status == core::Status::ok || status == core::Status::verification_failed ||
                status == core::Status::invalid_point || status == core::Status::invalid_scalar ||
                status == core::Status::invalid_index);
  return 0;
}
