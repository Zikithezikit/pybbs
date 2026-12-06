#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include <doctest/doctest.h>

#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/generators.hpp"
#include "core/hash.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/signature.hpp"
#include "support.hpp"

using namespace pybbs::core;
using namespace pybbs::core::testing;

namespace {

constexpr auto suite = Ciphersuite::bls12_381_sha_256;

// The inputs of one call to sign or verify, with working space.
struct Call {
  std::array<std::uint8_t, scalar_size> secret_key = scalar_octets(7);
  std::array<std::uint8_t, public_key_size> public_key = public_key_of(scalar_of(secret_key));
  std::vector<Octets> message_octets{{}, {1, 2, 3}, Octets(100, 0xa5)};
  MessageViews messages{message_octets.begin(), message_octets.end()};
  Octets header{0x11, 0x22};
  std::vector<G1Affine> generators = generators_for(suite, messages.size());
  std::vector<Scalar> scalars = std::vector<Scalar>(messages.size());
  Octets scratch = Octets(signature_scratch_size(messages.size(), header.size()));
  std::array<std::uint8_t, signature_size> signature{};

  Status sign() {
    return pybbs::core::sign(suite, secret_key, public_key, generators, header, messages, scalars,
                             scratch, signature);
  }
  Status verify() {
    return pybbs::core::verify(suite, public_key, signature, generators, header, messages, scalars,
                               scratch);
  }
};

}  // namespace

TEST_CASE("a signature verifies, and a change to it does not") {
  Call call;
  REQUIRE(call.sign() == Status::ok);
  CHECK(call.verify() == Status::ok);
  // The message scalars are secret for the signer and for a holder.
  CHECK(all_zero(std::as_bytes(std::span{call.scalars})));

  call.signature.back() ^= 1U;
  CHECK(call.verify() == Status::verification_failed);
  call.signature.back() ^= 1U;
  call.header.push_back(0);
  call.scratch.resize(signature_scratch_size(call.messages.size(), call.header.size()));
  CHECK(call.verify() == Status::verification_failed);
}

TEST_CASE("sign refuses a public key of another secret key") {
  Call call;
  call.public_key = public_key_of(scalar_of(scalar_octets(8)));
  CHECK(call.sign() == Status::key_mismatch);
  CHECK(all_zero(std::as_bytes(std::span{call.signature})));
}

TEST_CASE("sign refuses a secret key outside [1, r - 1]") {
  Call call;
  call.secret_key = {};
  CHECK(call.sign() == Status::invalid_scalar);
}

TEST_CASE("sign and verify check every length before they start") {
  Call call;
  CHECK(pybbs::core::sign(suite, std::span{call.secret_key}.first(31), call.public_key,
                          call.generators, call.header, call.messages, call.scalars, call.scratch,
                          call.signature) == Status::invalid_length);
  CHECK(pybbs::core::sign(suite, call.secret_key, std::span{call.public_key}.first(95),
                          call.generators, call.header, call.messages, call.scalars, call.scratch,
                          call.signature) == Status::invalid_length);
  CHECK(pybbs::core::sign(suite, call.secret_key, call.public_key, call.generators, call.header,
                          call.messages, call.scalars, call.scratch,
                          std::span{call.signature}.first(79)) == Status::invalid_length);
  CHECK(pybbs::core::verify(suite, call.public_key, std::span{call.signature}.first(79),
                            call.generators, call.header, call.messages, call.scalars,
                            call.scratch) == Status::invalid_length);

  const std::span<const G1Affine> short_generators = std::span{call.generators}.first(3);
  CHECK(pybbs::core::sign(suite, call.secret_key, call.public_key, short_generators, call.header,
                          call.messages, call.scalars, call.scratch,
                          call.signature) == Status::invalid_length);
  CHECK(pybbs::core::verify(suite, call.public_key, call.signature, short_generators, call.header,
                            call.messages, call.scalars, call.scratch) == Status::invalid_length);

  const std::span<Scalar> short_scalars = std::span{call.scalars}.first(2);
  CHECK(pybbs::core::sign(suite, call.secret_key, call.public_key, call.generators, call.header,
                          call.messages, short_scalars, call.scratch,
                          call.signature) == Status::invalid_length);

  const std::span<std::uint8_t> short_scratch =
      std::span{call.scratch}.first(call.scratch.size() - 1);
  CHECK(pybbs::core::sign(suite, call.secret_key, call.public_key, call.generators, call.header,
                          call.messages, call.scalars, short_scratch,
                          call.signature) == Status::buffer_too_small);
  CHECK(pybbs::core::verify(suite, call.public_key, call.signature, call.generators, call.header,
                            call.messages, call.scalars,
                            short_scratch) == Status::buffer_too_small);
}

TEST_CASE("verify reports a malformed signature or public key") {
  Call call;
  REQUIRE(call.sign() == Status::ok);
  std::ranges::copy(r_minus_one, std::span{call.signature}.last(scalar_size).begin());
  CHECK(call.verify() == Status::verification_failed);
  call.signature.fill(0);
  CHECK(call.verify() == Status::invalid_point);
  REQUIRE(call.sign() == Status::ok);
  call.public_key.fill(0);
  CHECK(call.verify() == Status::invalid_point);
}

TEST_CASE("message limits") {
  CHECK(check_messages({}) == Status::ok);
  const Octets longest(max_message_size);
  const std::span<const std::uint8_t> longest_view{longest};
  const MessageViews one_longest{longest_view};
  CHECK(check_messages(one_longest) == Status::ok);

  const Octets too_long(max_message_size + 1);
  const MessageViews one_too_long{std::span<const std::uint8_t>{too_long}};
  CHECK(check_messages(one_too_long) == Status::limit_exceeded);

  // The same 16 MiB buffer, enough times to pass the total.
  const MessageViews at_total(max_total_message_size / max_message_size, longest_view);
  CHECK(check_messages(at_total) == Status::ok);
  MessageViews over_total = at_total;
  over_total.emplace_back(longest_view.first(1));
  CHECK(check_messages(over_total) == Status::limit_exceeded);

  const MessageViews too_many(max_messages + 1);
  CHECK(check_messages(too_many) == Status::limit_exceeded);
  CHECK(check_messages(std::span{too_many}.first(max_messages)) == Status::ok);
}

TEST_CASE("calculate_domain checks its inputs") {
  Call call;
  Scalar domain{};
  CHECK(calculate_domain(suite, std::span{call.public_key}.first(95), call.generators, call.header,
                         api_id_of(suite).view(), call.scratch, domain) == Status::invalid_length);
  CHECK(calculate_domain(suite, call.public_key, {}, call.header, api_id_of(suite).view(),
                         call.scratch, domain) == Status::invalid_length);
  const std::vector<G1Affine> too_many(max_generators + 1, call.generators.front());
  CHECK(calculate_domain(suite, call.public_key, too_many, call.header, api_id_of(suite).view(),
                         call.scratch, domain) == Status::limit_exceeded);
  const Octets long_header(max_header_size + 1);
  CHECK(calculate_domain(suite, call.public_key, call.generators, long_header,
                         api_id_of(suite).view(), call.scratch, domain) == Status::limit_exceeded);
  // The scratch size is not checked up front: every write checks for room.
  const std::size_t needed = public_key_size + length_prefix_size +
                             (call.generators.size() * g1_point_size) + api_id_of(suite).size +
                             length_prefix_size + call.header.size();
  for (std::size_t size = 0; size < needed; ++size) {
    CAPTURE(size);
    CHECK(calculate_domain(suite, call.public_key, call.generators, call.header,
                           api_id_of(suite).view(), std::span{call.scratch}.first(size),
                           domain) == Status::buffer_too_small);
  }
  CHECK(calculate_domain(suite, call.public_key, call.generators, call.header,
                         api_id_of(suite).view(), std::span{call.scratch}.first(needed),
                         domain) == Status::ok);
  // The tag is api_id || "H2S_", so an api_id of 255 octets leaves no room.
  const Octets long_api_id(max_dst_size, 0x41);
  CHECK(calculate_domain(suite, call.public_key, call.generators, call.header, long_api_id,
                         call.scratch, domain) == Status::limit_exceeded);
}

TEST_CASE("sign and verify refuse a value that is not a ciphersuite") {
  Call call;
  REQUIRE(call.sign() == Status::ok);
  CHECK(pybbs::core::sign(unknown_suite, call.secret_key, call.public_key, call.generators,
                          call.header, call.messages, call.scalars, call.scratch,
                          call.signature) == Status::internal_error);
  CHECK(all_zero(std::as_bytes(std::span{call.signature})));
  REQUIRE(call.sign() == Status::ok);
  CHECK(pybbs::core::verify(unknown_suite, call.public_key, call.signature, call.generators,
                            call.header, call.messages, call.scalars,
                            call.scratch) == Status::internal_error);
}

TEST_CASE("sign checks the header and the messages against the limits") {
  Call call;
  call.header = Octets(max_header_size + 1);
  call.signature.fill(0xff);
  CHECK(call.sign() == Status::limit_exceeded);
  CHECK(all_zero(std::as_bytes(std::span{call.signature})));
  Call many;
  many.messages = MessageViews(max_messages + 1);
  CHECK(many.sign() == Status::limit_exceeded);
}

TEST_CASE("sign leaves zeros in a signature buffer when a size check fails") {
  Call call;
  call.signature.fill(0xff);
  call.scratch.pop_back();
  CHECK(call.sign() == Status::buffer_too_small);
  CHECK(all_zero(std::as_bytes(std::span{call.signature})));
  std::array<std::uint8_t, signature_size> signature{};
  signature.fill(0xff);
  const std::span<const std::uint8_t> short_key = std::span{call.secret_key}.first(scalar_size - 1);
  CHECK(sign(suite, short_key, call.public_key, call.generators, call.header, call.messages,
             call.scalars, call.scratch, signature) == Status::invalid_length);
  CHECK(all_zero(std::as_bytes(std::span{signature})));
}

TEST_CASE("compute_b needs one generator more than messages") {
  Call call;
  const Scalar domain = scalar_of(scalar_octets(3));
  G1 b{};
  CHECK(compute_b(suite, std::span{call.generators}.first(2), domain, call.scalars, b) ==
        Status::invalid_length);
  const std::vector<Scalar> too_many(max_messages + 1, domain);
  const std::vector<G1Affine> generators(max_messages + 2, call.generators.front());
  CHECK(compute_b(suite, generators, domain, too_many, b) == Status::limit_exceeded);
}

TEST_CASE("CoreSign refuses SK + e = 0 and A = identity") {
  const Scalar one = scalar_of(scalar_octets(1));
  const Scalar minus_one = scalar_of(r_minus_one);
  G1 base{};
  REQUIRE(g1_generator(base) == Status::ok);
  Signature signature{};

  CHECK(finish_signature(one, minus_one, base, signature) == Status::internal_error);

  // B is the identity, so A would be too.
  const G1 identity{};
  CHECK(finish_signature(one, one, identity, signature) == Status::internal_error);

  CHECK(finish_signature(one, one, base, signature) == Status::ok);
}

TEST_CASE("CoreVerify rejects a signature with A * e = B") {
  Call call;
  const Dst api_id = api_id_of(suite);
  REQUIRE(messages_to_scalars(suite, api_id.view(), call.messages, call.scalars) == Status::ok);
  Scalar domain{};
  REQUIRE(calculate_domain(suite, call.public_key, call.generators, call.header, api_id.view(),
                           call.scratch, domain) == Status::ok);
  G1 b{};
  REQUIRE(compute_b(suite, call.generators, domain, call.scalars, b) == Status::ok);
  // A = B / e, the signature of the secret key 0.
  Signature forged{};
  forged.e = scalar_of(scalar_octets(5));
  Scalar inverse{};
  REQUIRE(scalar_inverse_ct(forged.e, inverse) == Status::ok);
  G1 a{};
  REQUIRE(g1_mult_ct(b, inverse, a) == Status::ok);
  REQUIRE(g1_to_affine(a, forged.a) == Status::ok);
  G2Affine w{};
  REQUIRE(octets_to_pubkey(call.public_key, w) == Status::ok);
  CHECK(core_verify(suite, call.public_key, w, forged, call.generators, call.header, call.scalars,
                    api_id.view(), call.scratch) == Status::verification_failed);
}

TEST_CASE("the core operations check the generator count and the scratch space") {
  Call call;
  const Dst api_id = api_id_of(suite);
  const Scalar key = scalar_of(call.secret_key);
  Signature signature{};
  const std::span<const G1Affine> short_generators = std::span{call.generators}.first(2);
  const std::span<std::uint8_t> short_scratch = std::span{call.scratch}.first(10);
  CHECK(core_sign(suite, key, call.public_key, short_generators, call.header, call.scalars,
                  api_id.view(), call.scratch, signature) == Status::invalid_length);
  CHECK(core_sign(suite, key, call.public_key, call.generators, call.header, call.scalars,
                  api_id.view(), short_scratch, signature) == Status::buffer_too_small);
  G2Affine w{};
  REQUIRE(octets_to_pubkey(call.public_key, w) == Status::ok);
  CHECK(core_verify(suite, call.public_key, w, signature, short_generators, call.header,
                    call.scalars, api_id.view(), call.scratch) == Status::invalid_length);
  CHECK(core_verify(suite, call.public_key, w, signature, call.generators, call.header,
                    call.scalars, api_id.view(), short_scratch) == Status::buffer_too_small);
}

TEST_CASE("scalar addition and inversion") {
  const Scalar one = scalar_of(scalar_octets(1));
  const Scalar minus_one = scalar_of(r_minus_one);
  Scalar out{};
  CHECK(scalar_add_ct(one, minus_one, out) == Status::invalid_scalar);
  CHECK(all_zero(std::as_bytes(std::span{out.value.b})));
  CHECK(scalar_add_ct(one, one, out) == Status::ok);
  const Scalar zero{};
  CHECK(scalar_add_ct(zero, one, out) == Status::invalid_scalar);
  CHECK(scalar_inverse_ct(zero, out) == Status::invalid_scalar);
  // -1 is its own inverse.
  REQUIRE(scalar_inverse_ct(minus_one, out) == Status::ok);
  std::array<std::uint8_t, scalar_size> octets{};
  REQUIRE(scalar_to_bytes(out, octets) == Status::ok);
  CHECK(octets == r_minus_one);
}
