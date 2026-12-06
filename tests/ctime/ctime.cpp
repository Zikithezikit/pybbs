// Constant-time test, in the style of libsecp256k1's ctime_tests.
//
// Every secret input is marked undefined for valgrind memcheck before the
// operation runs. A branch or a memory index that depends on a secret then
// shows up as "Conditional jump or move depends on uninitialised value(s)"
// or "Use of uninitialised value of size N". Outputs that are public once the
// operation returns, such as the public key or the proof, are marked defined
// again before the next step uses them.
//
//   valgrind --error-exitcode=1 --track-origins=yes
//       --suppressions=tests/ctime/blst.supp build/ctime/tests/ctime/ctime_test
//
// Outside valgrind the marks do nothing and the program only checks that
// every operation succeeds.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <vector>

#include <valgrind/memcheck.h>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/generators.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/proof.hpp"
#include "core/signature.hpp"
#include "core/status.hpp"

namespace {

namespace core = pybbs::core;
using Octets = std::vector<std::uint8_t>;
using MessageViews = std::vector<std::span<const std::uint8_t>>;

template <typename T>
void mark_secret(std::span<T> data) {
  VALGRIND_MAKE_MEM_UNDEFINED(data.data(), data.size_bytes());
}

template <typename T>
void mark_public(std::span<T> data) {
  VALGRIND_MAKE_MEM_DEFINED(data.data(), data.size_bytes());
}

bool check(const char* step, const core::Status status) {
  if (status != core::Status::ok) {
    std::fprintf(stderr, "ctime: %s failed with status %d\n", step, static_cast<int>(status));
    return false;
  }
  return true;
}

// Fixed, arbitrary inputs. Their values do not matter, only that the
// operations run on them with the secrets marked.
Octets filled(const std::size_t size, const std::uint8_t seed) {
  Octets out(size);
  std::uint8_t next = seed;
  for (std::uint8_t& octet : out) {
    next = static_cast<std::uint8_t>((next * 29U) + 7U);
    octet = next;
  }
  return out;
}

struct Inputs {
  core::Ciphersuite suite = core::Ciphersuite::bls12_381_sha_256;
  Octets key_material = filled(core::min_key_material_size, 1);
  Octets key_info = filled(10, 2);
  std::vector<Octets> message_octets{filled(0, 3), filled(1, 4), filled(32, 5), filled(100, 6)};
  MessageViews messages{message_octets.begin(), message_octets.end()};
  Octets header = filled(20, 7);
  Octets presentation_header = filled(12, 8);
  std::vector<std::size_t> disclosed_indexes{1};
  std::vector<core::G1Affine> generators;
};

bool keygen_and_sk_to_pk(Inputs& in, std::span<std::uint8_t> secret_key,
                         std::span<std::uint8_t> public_key) {
  core::Dst key_dst{};
  if (!check("default_key_dst", core::default_key_dst(in.suite, key_dst))) {
    return false;
  }
  Octets scratch(core::keygen_scratch_size(in.key_material.size(), in.key_info.size()));
  core::Scalar sk{};
  mark_secret(std::span{in.key_material});
  if (!check("keygen",
             core::keygen(in.suite, in.key_material, in.key_info, key_dst.view(), scratch, sk))) {
    return false;
  }
  core::G2Affine pk{};
  if (!check("sk_to_pk", core::sk_to_pk(sk, pk)) ||
      !check("scalar_to_bytes", core::scalar_to_bytes(sk, secret_key))) {
    return false;
  }
  if (!check("pubkey_to_octets", core::pubkey_to_octets(pk, public_key))) {
    return false;
  }
  mark_public(public_key);
  return true;
}

bool sign_and_verify(Inputs& in, std::span<std::uint8_t> secret_key,
                     std::span<const std::uint8_t> public_key, std::span<std::uint8_t> signature) {
  std::vector<core::Scalar> message_scalars(in.messages.size());
  Octets scratch(core::signature_scratch_size(in.messages.size(), in.header.size()));
  mark_secret(secret_key);
  for (Octets& message : in.message_octets) {
    mark_secret(std::span{message});
  }
  if (!check("sign", core::sign(in.suite, secret_key, public_key, in.generators, in.header,
                                in.messages, message_scalars, scratch, signature))) {
    return false;
  }
  // A holder runs Verify on the signature and on messages it may never
  // disclose, so both stay secret here.
  if (!check("verify", core::verify(in.suite, public_key, signature, in.generators, in.header,
                                    in.messages, message_scalars, scratch))) {
    return false;
  }
  mark_public(signature);
  for (Octets& message : in.message_octets) {
    mark_public(std::span{message});
  }
  return true;
}

bool proof_gen(Inputs& in, std::span<const std::uint8_t> public_key,
               std::span<std::uint8_t> signature) {
  const std::size_t count = in.messages.size();
  const std::size_t disclosed = in.disclosed_indexes.size();
  const std::size_t undisclosed = count - disclosed;
  Octets random_octets = filled(core::proof_random_octets_size(undisclosed), 9);
  std::vector<core::Scalar> message_scalars(count);
  std::vector<core::Scalar> disclosed_scalars(disclosed);
  std::vector<core::Scalar> random_scalars(undisclosed + core::proof_fixed_random_count);
  Octets scratch(
      core::proof_scratch_size(count, disclosed, in.header.size(), in.presentation_header.size()));
  Octets proof(core::proof_size_floor + (undisclosed * core::scalar_size));

  // The holder's secrets: the signature, the random octets and every message
  // the proof does not disclose.
  mark_secret(signature);
  mark_secret(std::span{random_octets});
  std::size_t next_disclosed = 0;
  for (std::size_t index = 0; index < count; ++index) {
    if (next_disclosed < disclosed && in.disclosed_indexes[next_disclosed] == index) {
      ++next_disclosed;
    } else {
      mark_secret(std::span{in.message_octets[index]});
    }
  }
  const core::ProofGenWorkspace workspace{
      .random_octets = random_octets,
      .message_scalars = message_scalars,
      .disclosed_scalars = disclosed_scalars,
      .random_scalars = random_scalars,
      .scratch = scratch,
  };
  if (!check("proof_gen", core::proof_gen(in.suite, public_key, signature, in.generators, in.header,
                                          in.presentation_header, in.messages, in.disclosed_indexes,
                                          workspace, proof))) {
    return false;
  }
  mark_public(std::span{proof});
  return true;
}

bool run(const core::Ciphersuite suite) {
  Inputs in;
  in.suite = suite;
  core::Dst api_id{};
  if (!check("make_api_id", core::make_api_id(suite, api_id))) {
    return false;
  }
  in.generators.resize(in.messages.size() + 1);
  core::GeneratorState state{};
  if (!check("create_generators",
             core::create_generators(suite, api_id.view(), state, in.generators))) {
    return false;
  }
  std::array<std::uint8_t, core::secret_key_size> secret_key{};
  std::array<std::uint8_t, core::public_key_size> public_key{};
  std::array<std::uint8_t, core::signature_size> signature{};
  return keygen_and_sk_to_pk(in, secret_key, public_key) &&
         sign_and_verify(in, secret_key, public_key, signature) &&
         proof_gen(in, public_key, signature);
}

}  // namespace

int main() {
  if (RUNNING_ON_VALGRIND == 0U) {
    std::fprintf(stderr, "ctime: not running under valgrind, the secret marks do nothing\n");
  }
  const bool sha = run(core::Ciphersuite::bls12_381_sha_256);
  const bool shake = run(core::Ciphersuite::bls12_381_shake_256);
  return sha && shake ? 0 : 1;
}
