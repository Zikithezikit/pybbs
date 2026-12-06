// octets_to_signature on arbitrary input. Whatever it accepts has to encode
// back to the same octets.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

#include "core/codec.hpp"
#include "core/limits.hpp"
#include "fuzz_input.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace pybbs;
  const auto octets = fuzz::input(data, size);
  core::Signature signature{};
  if (!core::is_ok(core::octets_to_signature(octets, signature))) {
    return 0;
  }
  std::array<std::uint8_t, core::signature_size> encoded{};
  fuzz::require(core::is_ok(core::signature_to_octets(signature, encoded)));
  fuzz::require(std::ranges::equal(encoded, octets));
  return 0;
}
