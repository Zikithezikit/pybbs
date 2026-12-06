// expand_message and hash_to_scalar of both suites on arbitrary input.
//
// The first three octets choose the suite, the tag length and the output
// length. The SHAKE-256 result is compared with expand_message_xof written
// out on the incremental SHAKE-256 interface, absorbing the message in two
// parts split at a fuzzed position.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "core/ciphersuite.hpp"
#include "core/hash.hpp"
#include "core/keccak.hpp"
#include "core/limits.hpp"
#include "fuzz_input.hpp"

namespace {

using namespace pybbs;

constexpr std::size_t header_size = 4;
constexpr std::size_t max_output_size = 512;

void check_xof(const std::span<const std::uint8_t> message, const std::span<const std::uint8_t> dst,
               const std::span<const std::uint8_t> expected, const std::size_t split) {
  const std::array<std::uint8_t, 2> output_size{
      static_cast<std::uint8_t>(expected.size() >> 8U),
      static_cast<std::uint8_t>(expected.size() & 0xffU),
  };
  const std::array<std::uint8_t, 1> dst_size{static_cast<std::uint8_t>(dst.size())};
  const std::size_t first = std::min(split, message.size());
  core::Shake256 state{};
  fuzz::require(core::is_ok(core::shake256_absorb(state, message.first(first))));
  fuzz::require(core::is_ok(core::shake256_absorb(state, message.subspan(first))));
  fuzz::require(core::is_ok(core::shake256_absorb(state, output_size)));
  fuzz::require(core::is_ok(core::shake256_absorb(state, dst)));
  fuzz::require(core::is_ok(core::shake256_absorb(state, dst_size)));
  std::array<std::uint8_t, max_output_size> output{};
  const std::span<std::uint8_t> out = std::span{output}.first(expected.size());
  fuzz::require(core::is_ok(core::shake256_squeeze(state, out)));
  fuzz::require(std::ranges::equal(out, expected));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const auto octets = fuzz::input(data, size);
  if (octets.size() < header_size) {
    return 0;
  }
  std::array<std::uint8_t, header_size> header{};
  std::ranges::copy(octets.first(header_size), header.begin());
  const auto [suite_octet, output_octet, dst_octet, split_octet] = header;
  const bool is_shake = (suite_octet & 1U) != 0;
  const auto suite =
      is_shake ? core::Ciphersuite::bls12_381_shake_256 : core::Ciphersuite::bls12_381_sha_256;
  // Nine bits of output length: one from the suite octet and eight more.
  const std::size_t output_high = (suite_octet & 2U) != 0 ? 256 : 0;
  const std::size_t output_size = 1 + output_high + output_octet;
  const std::size_t split = split_octet;
  const auto body = octets.subspan(header_size);
  const std::size_t dst_size = std::min<std::size_t>(dst_octet, body.size());
  const auto dst = body.first(dst_size);
  const auto message = body.subspan(dst_size);

  std::array<std::uint8_t, max_output_size> output{};
  const std::span<std::uint8_t> out = std::span{output}.first(output_size);
  const core::Status status = core::expand_message(suite, message, dst, out);
  // The only refusal in this range of inputs is an empty tag.
  fuzz::require(core::is_ok(status) == !dst.empty());
  if (!core::is_ok(status)) {
    return 0;
  }
  if (is_shake) {
    check_xof(message, dst, out, split);
  }
  core::Scalar scalar{};
  fuzz::require(core::is_ok(core::hash_to_scalar(suite, message, dst, scalar)));
  std::array<std::uint8_t, core::scalar_size> encoded{};
  fuzz::require(core::is_ok(core::scalar_to_bytes(scalar, encoded)));
  return 0;
}
