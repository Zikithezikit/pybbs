// Verify of both suites on structured input.
//
// Layout: one octet whose low bit chooses the suite and whose next four bits
// give the number of messages (0 to 15), the public key (96 octets), the
// signature (80 octets), then the header and each message as one length
// octet followed by that many octets. A short input ends the list early.
// The seeds are the signature fixtures, so mutations reach the pairing.

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "core/ciphersuite.hpp"
#include "core/limits.hpp"
#include "core/signature.hpp"
#include "fuzz_input.hpp"

namespace {

using namespace pybbs;

constexpr std::size_t max_fuzz_messages = 15;
static_assert(max_fuzz_messages <= fuzz::max_messages);
constexpr std::size_t fixed_size = 1 + core::public_key_size + core::signature_size;
constexpr std::size_t max_part_size = 255;

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const auto octets = fuzz::input(data, size);
  if (octets.size() < fixed_size) {
    return 0;
  }
  const std::uint8_t control = octets.front();
  const auto suite = (control & 1U) == 0 ? core::Ciphersuite::bls12_381_sha_256
                                         : core::Ciphersuite::bls12_381_shake_256;
  const std::size_t message_count = (control >> 1U) & 0x0fU;
  const auto public_key = octets.subspan(1, core::public_key_size);
  const auto signature = octets.subspan(1 + core::public_key_size, core::signature_size);
  auto rest = octets.subspan(fixed_size);
  const auto header = fuzz::next_part(rest);
  std::vector<std::span<const std::uint8_t>> messages;
  for (std::size_t index = 0; index < message_count; ++index) {
    messages.push_back(fuzz::next_part(rest));
  }

  const auto generators = std::span{fuzz::generators_of(suite)}.first(message_count + 1);
  std::vector<core::Scalar> scalars(message_count);
  std::vector<std::uint8_t> scratch(core::signature_scratch_size(message_count, max_part_size));
  const core::Status status =
      core::verify(suite, public_key, signature, generators, header, messages, scalars, scratch);
  // Every well-sized input is either accepted or refused for a reason that
  // belongs to the input, never for a reason that points at a bug.
  fuzz::require(status == core::Status::ok || status == core::Status::verification_failed ||
                status == core::Status::invalid_point || status == core::Status::invalid_scalar);
  return 0;
}
