// Differential test against libbbs (Fraunhofer AISEC), a second
// implementation of the same draft, on the same inputs.
//
// The first octet chooses the operation, modulo 3, and the rest of the input
// is that operation's layout:
//
//   0  Verify, in the layout of structured.hpp. Both accept or both refuse.
//   1  ProofVerify, in the layout of structured.hpp. Both accept or both
//      refuse.
//   2  SkToPk and Sign. One octet whose low bit chooses the suite and whose
//      next four bits give the number of messages, the secret key (32
//      octets), then the header and the messages as in Verify. Both refuse
//      the key or both give the same public key; both refuse or both give
//      the same signature, which libbbs then accepts. Sign is deterministic.
//
// libbbs is built from the commit pinned in tests/vectors/manifest.json.
// Its own limits are far above the sizes used here.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

extern "C" {
#include <bbs.h>
}

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/signature.hpp"
#include "core/status.hpp"
#include "fuzz_input.hpp"
#include "structured.hpp"

namespace {

using namespace pybbs;
using fuzz::Part;

constexpr std::uint8_t empty_octets[1]{};

[[nodiscard]] const bbs_ciphersuite* libbbs_suite(const core::Ciphersuite suite) {
  return suite == core::Ciphersuite::bls12_381_sha_256 ? bbs_sha256_ciphersuite
                                                       : bbs_shake256_ciphersuite;
}

// libbbs takes a pointer and a length. An empty part gets a valid pointer.
[[nodiscard]] bbs_message libbbs_message(const Part part) {
  return {.loc = part.empty() ? empty_octets : part.data(), .len = part.size()};
}

[[nodiscard]] std::vector<bbs_message> libbbs_messages(const std::span<const Part> parts) {
  std::vector<bbs_message> messages;
  messages.reserve(parts.size());
  for (const Part part : parts) {
    messages.push_back(libbbs_message(part));
  }
  return messages;
}

void compare_verify(const Part octets) {
  fuzz::VerifyInput in;
  if (!fuzz::read_verify_input(octets, in)) {
    return;
  }
  const bool ours = fuzz::call_verify(in) == core::Status::ok;
  const auto messages = libbbs_messages(in.messages);
  const bool theirs =
      bbs_verify(libbbs_suite(in.suite), in.public_key.data(), in.signature.data(),
                 libbbs_message(in.header), messages.data(), messages.size()) == BBS_OK;
  fuzz::require(ours == theirs);
}

// Strictly ascending and each below count, checked here rather than with the
// core's own check, which is under test.
[[nodiscard]] bool ascending_below(const std::span<const std::size_t> indexes,
                                   const std::size_t count) {
  for (std::size_t position = 0; position < indexes.size(); ++position) {
    if (indexes[position] >= count ||
        (position > 0 && indexes[position] <= indexes[position - 1])) {
      return false;
    }
  }
  return true;
}

void compare_proof_verify(const Part octets) {
  fuzz::ProofVerifyInput in;
  if (!fuzz::read_proof_verify_input(octets, in)) {
    return;
  }
  std::size_t undisclosed = 0;
  const bool length_ok = core::is_ok(core::proof_undisclosed_count(in.proof.size(), undisclosed));
  const std::size_t count = undisclosed + in.messages.size();
  if (count > fuzz::max_messages) {
    return;
  }
  const bool ours = fuzz::call_proof_verify(in, undisclosed) == core::Status::ok;
  fuzz::require(length_ok || !ours);
  // libbbs reads past the end of the proof when the indexes are out of order,
  // repeated or out of range, and only refuses them afterwards. Such indexes
  // are not passed on; the core has to refuse them on its own.
  if (!ascending_below(in.indexes, count)) {
    fuzz::require(!ours);
    return;
  }
  // libbbs takes every message, with the disclosed ones at their indexes and
  // empty entries for the others.
  std::vector<bbs_message> messages(count, bbs_message{});
  for (std::size_t position = 0; position < in.indexes.size(); ++position) {
    messages[in.indexes[position]] = libbbs_message(in.messages[position]);
  }
  const bool theirs =
      bbs_proof_verify(libbbs_suite(in.suite), in.public_key.data(), libbbs_message(in.proof),
                       libbbs_message(in.header), libbbs_message(in.presentation_header),
                       in.indexes.data(), in.indexes.size(), messages.data(), count) == BBS_OK;
  fuzz::require(ours == theirs);
}

// SkToPk with the core. False if the key is refused.
[[nodiscard]] bool our_public_key(const Part secret_key,
                                  std::array<std::uint8_t, core::public_key_size>& out) {
  core::Scalar scalar{};
  core::G2Affine point{};
  return core::is_ok(core::scalar_from_bytes(secret_key, scalar)) &&
         core::is_ok(core::sk_to_pk(scalar, point)) &&
         core::is_ok(core::pubkey_to_octets(point, out));
}

void compare_sign(const Part octets) {
  constexpr std::size_t fixed_size = 1 + core::secret_key_size;
  if (octets.size() < fixed_size) {
    return;
  }
  const std::uint8_t control = octets.front();
  const core::Ciphersuite suite = fuzz::suite_of(control);
  const Part secret_key = octets.subspan(1, core::secret_key_size);
  auto rest = octets.subspan(fixed_size);
  const Part header = fuzz::next_part(rest);
  std::vector<Part> parts((control >> 1U) & 0x0fU);
  for (Part& part : parts) {
    part = fuzz::next_part(rest);
  }

  std::array<std::uint8_t, core::public_key_size> public_key{};
  std::array<std::uint8_t, core::public_key_size> their_public_key{};
  const bool key_ok = our_public_key(secret_key, public_key);
  fuzz::require(key_ok == (bbs_sk_to_pk(libbbs_suite(suite), secret_key.data(),
                                        their_public_key.data()) == BBS_OK));
  if (!key_ok) {
    return;
  }
  fuzz::require(public_key == their_public_key);

  const auto generators = std::span{fuzz::generators_of(suite)}.first(parts.size() + 1);
  std::vector<core::Scalar> scalars(parts.size());
  std::vector<std::uint8_t> scratch(core::signature_scratch_size(parts.size(), header.size()));
  std::array<std::uint8_t, core::signature_size> signature{};
  std::array<std::uint8_t, core::signature_size> their_signature{};
  const bool signed_ok = core::is_ok(core::sign(suite, secret_key, public_key, generators, header,
                                                parts, scalars, scratch, signature));
  const auto messages = libbbs_messages(parts);
  fuzz::require(signed_ok == (bbs_sign(libbbs_suite(suite), secret_key.data(), public_key.data(),
                                       their_signature.data(), libbbs_message(header),
                                       messages.data(), messages.size()) == BBS_OK));
  if (!signed_ok) {
    return;
  }
  fuzz::require(signature == their_signature);
  fuzz::require(bbs_verify(libbbs_suite(suite), public_key.data(), signature.data(),
                           libbbs_message(header), messages.data(), messages.size()) == BBS_OK);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const Part octets = fuzz::input(data, size);
  if (octets.empty()) {
    return 0;
  }
  const Part rest = octets.subspan(1);
  switch (octets.front() % 3U) {
    case 0:
      compare_verify(rest);
      break;
    case 1:
      compare_proof_verify(rest);
      break;
    default:
      compare_sign(rest);
      break;
  }
  return 0;
}
