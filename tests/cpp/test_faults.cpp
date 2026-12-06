// Fault tests: each operation runs once for every check it makes, with that
// one check failing. A failed check has to make the whole operation fail and
// leave no partial output behind, wherever in the call it happens.
//
// These reach the error paths that no valid input can, such as an internal
// step that rejects a point its caller has already checked. The core under
// test is linked with declassify_faults.cpp.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <doctest/doctest.h>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/proof.hpp"
#include "core/selftest.hpp"
#include "core/signature.hpp"
#include "faults.hpp"
#include "proof_call.hpp"
#include "support.hpp"

using namespace pybbs::core;
using namespace pybbs::core::testing;

namespace {

// Runs the operation once without a fault to count its checks, then once
// with each of them failing in turn, then once more without a fault.
template <typename Operation>
void every_failed_check_fails(Operation operation) {
  fail_check(0);
  REQUIRE(operation() == Status::ok);
  const std::size_t count = checks_seen();
  REQUIRE(count > 0);
  for (std::size_t number = 1; number <= count; ++number) {
    CAPTURE(number);
    fail_check(number);
    CHECK(operation() != Status::ok);
  }
  fail_check(0);
  CHECK(operation() == Status::ok);
}

constexpr std::array suites{Ciphersuite::bls12_381_sha_256, Ciphersuite::bls12_381_shake_256};

}  // namespace

TEST_CASE("every failed check makes KeyGen and SkToPk fail") {
  for (const Ciphersuite suite : suites) {
    CAPTURE(suite);
    const Octets key_material(min_key_material_size, 0x42);
    const Octets key_info{1, 2, 3};
    Dst key_dst{};
    REQUIRE(default_key_dst(suite, key_dst) == Status::ok);
    Octets scratch(keygen_scratch_size(key_material.size(), key_info.size()));
    every_failed_check_fails([&] {
      Scalar secret_key{};
      const Status status =
          keygen(suite, key_material, key_info, key_dst.view(), scratch, secret_key);
      if (status != Status::ok) {
        CHECK(all_zero(std::as_bytes(std::span{&secret_key, 1})));
      }
      return status;
    });
  }
  const Scalar secret_key = scalar_of(scalar_octets(9));
  every_failed_check_fails([&] {
    G2Affine public_key{};
    return sk_to_pk(secret_key, public_key);
  });
}

TEST_CASE("every failed check makes Sign and Verify fail") {
  for (const Ciphersuite suite : suites) {
    CAPTURE(suite);
    ProofCall call;
    call.suite = suite;
    call.prepare();
    std::vector<Scalar> scalars(call.messages.size());
    Octets scratch(signature_scratch_size(call.messages.size(), call.header.size()));
    every_failed_check_fails([&] {
      std::array<std::uint8_t, signature_size> signature{};
      const Status status = sign(suite, call.secret_key, call.public_key, call.generators,
                                 call.header, call.messages, scalars, scratch, signature);
      CHECK(all_zero(std::as_bytes(std::span{scalars})));
      if (status != Status::ok) {
        CHECK(all_zero(std::as_bytes(std::span{signature})));
      }
      return status;
    });
    every_failed_check_fails([&] {
      return verify(suite, call.public_key, call.signature, call.generators, call.header,
                    call.messages, scalars, scratch);
    });
  }
}

TEST_CASE("every failed check makes ProofGen and ProofVerify fail") {
  for (const Ciphersuite suite : suites) {
    CAPTURE(suite);
    ProofCall call;
    call.suite = suite;
    call.prepare();
    every_failed_check_fails([&] {
      const Status status = call.gen();
      CHECK(all_zero(std::as_bytes(std::span{call.message_scalars})));
      CHECK(all_zero(std::as_bytes(std::span{call.random_scalars})));
      if (status != Status::ok) {
        CHECK(all_zero(std::as_bytes(std::span{call.proof})));
      }
      return status;
    });
    REQUIRE(call.gen() == Status::ok);
    every_failed_check_fails([&] { return call.verify(); });
  }
}

TEST_CASE("every failed check makes the self-test fail") {
  every_failed_check_fails([] { return run_self_test(); });
}
