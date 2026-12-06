// octets_to_proof on arbitrary input. The length check has to agree with the
// decoder, and whatever the decoder accepts has to encode back to the same
// octets.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/codec.hpp"
#include "core/limits.hpp"
#include "fuzz_input.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace pybbs;
  const auto octets = fuzz::input(data, size);
  std::size_t count = 0;
  core::Proof proof{};
  if (!core::is_ok(core::proof_undisclosed_count(octets.size(), count))) {
    // A length the count refuses must be refused by the decoder as well.
    fuzz::require(!core::is_ok(core::octets_to_proof(octets, proof, {})));
    return 0;
  }
  std::vector<core::Scalar> undisclosed(count);
  if (!core::is_ok(core::octets_to_proof(octets, proof, undisclosed))) {
    return 0;
  }
  std::vector<std::uint8_t> encoded(octets.size());
  fuzz::require(core::is_ok(core::proof_to_octets(proof, undisclosed, encoded)));
  fuzz::require(std::ranges::equal(encoded, octets));
  return 0;
}
