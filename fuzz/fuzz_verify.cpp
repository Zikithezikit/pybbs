// Verify of both suites on structured input.
//
// Layout: one octet whose low bit chooses the suite and whose next four bits
// give the number of messages (0 to 15), the public key (96 octets), the
// signature (80 octets), then the header and each message as one length
// octet followed by that many octets. A short input ends the list early.
// The seeds are the signature fixtures, so mutations reach the pairing.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "core/ciphersuite.hpp"
#include "core/generators.hpp"
#include "core/limits.hpp"
#include "core/signature.hpp"
#include "fuzz_input.hpp"

namespace {

using namespace pybbs;

constexpr std::size_t max_fuzz_messages = 15;
constexpr std::size_t fixed_size = 1 + core::public_key_size + core::signature_size;
constexpr std::size_t max_part_size = 255;

using GeneratorList = std::array<core::G1Affine, max_fuzz_messages + 1>;

// The generators of one suite, computed on first use.
[[nodiscard]] const GeneratorList& generators_of(const core::Ciphersuite suite) {
  static const auto make = [](const core::Ciphersuite which) {
    GeneratorList list{};
    core::Dst api_id{};
    fuzz::require(core::is_ok(core::make_api_id(which, api_id)));
    core::GeneratorState state{};
    fuzz::require(core::is_ok(core::create_generators(which, api_id.view(), state, list)));
    return list;
  };
  static const GeneratorList sha = make(core::Ciphersuite::bls12_381_sha_256);
  static const GeneratorList shake = make(core::Ciphersuite::bls12_381_shake_256);
  return suite == core::Ciphersuite::bls12_381_sha_256 ? sha : shake;
}

// The next length-prefixed part of the input, or an empty span once the
// input is used up.
[[nodiscard]] std::span<const std::uint8_t> next_part(std::span<const std::uint8_t>& rest) {
  if (rest.empty()) {
    return {};
  }
  const std::size_t size = std::min<std::size_t>(rest.front(), rest.size() - 1);
  const auto part = rest.subspan(1, size);
  rest = rest.subspan(1 + size);
  return part;
}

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
  const auto header = next_part(rest);
  std::vector<std::span<const std::uint8_t>> messages;
  for (std::size_t index = 0; index < message_count; ++index) {
    messages.push_back(next_part(rest));
  }

  const auto generators = std::span{generators_of(suite)}.first(message_count + 1);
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
