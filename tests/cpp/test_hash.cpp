#include <array>
#include <cstdint>
#include <ostream>
#include <span>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/generators.hpp"
#include "core/hash.hpp"
#include "core/limits.hpp"
#include "support.hpp"

using namespace pybbs::core;
using namespace pybbs::core::testing;

namespace {

constexpr std::array<Ciphersuite, 2> suites{Ciphersuite::bls12_381_sha_256,
                                            Ciphersuite::bls12_381_shake_256};

constexpr std::array<std::uint8_t, 3> message{'a', 'b', 'c'};
constexpr std::array<std::uint8_t, 4> short_dst{'t', 'e', 's', 't'};

std::string_view text_of(const Dst& dst) {
  const auto view = dst.view();
  return {reinterpret_cast<const char*>(view.data()), view.size()};
}

}  // namespace

TEST_CASE("ciphersuite identifiers and the api_id") {
  Dst api_id{};
  REQUIRE(make_api_id(Ciphersuite::bls12_381_sha_256, api_id) == Status::ok);
  CHECK(text_of(api_id) == "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_");
  REQUIRE(make_api_id(Ciphersuite::bls12_381_shake_256, api_id) == Status::ok);
  CHECK(text_of(api_id) == "BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_H2G_HM2S_");

  std::string_view id;
  CHECK(ciphersuite_id(unknown_suite, id) == Status::internal_error);
  CHECK(id.empty());
  CHECK(make_api_id(unknown_suite, api_id) == Status::internal_error);
}

TEST_CASE("a tag holds at most 255 octets") {
  const std::array<std::uint8_t, max_dst_size> full{};
  Dst dst{};
  REQUIRE(dst_append(dst, std::span<const std::uint8_t>{full}.first(max_dst_size - 1)) ==
          Status::ok);
  CHECK(dst_append(dst, std::string_view{"ab"}) == Status::limit_exceeded);
  CHECK(dst_append(dst, std::span<const std::uint8_t>{full}.first(2)) == Status::limit_exceeded);
  CHECK(dst_append(dst, std::string_view{"a"}) == Status::ok);
  CHECK(dst.view().size() == max_dst_size);
  CHECK(dst_append(dst, std::string_view{"a"}) == Status::limit_exceeded);
  CHECK(make_dst(full, "a", dst) == Status::limit_exceeded);
  const std::array<std::uint8_t, max_dst_size + 1> over{};
  CHECK(make_dst(over, "", dst) == Status::limit_exceeded);

  dst.size = max_dst_size + 1;
  CHECK(dst_append(dst, std::string_view{}) == Status::internal_error);
  CHECK(dst_append(dst, std::span<const std::uint8_t>{}) == Status::internal_error);
}

TEST_CASE("expand_message checks its arguments") {
  std::array<std::uint8_t, expand_len> out{};
  const std::array<std::uint8_t, max_dst_size + 1> long_dst{};
  std::vector<std::uint8_t> large(max_hash_input_size + 1);
  for (const Ciphersuite suite : suites) {
    CHECK(expand_message(suite, message, short_dst, out) == Status::ok);
    CHECK(expand_message(suite, {}, short_dst, out) == Status::ok);
    CHECK(expand_message(suite, message, {}, out) == Status::invalid_length);
    CHECK(expand_message(suite, message, long_dst, out) == Status::limit_exceeded);
    CHECK(expand_message(suite, large, short_dst, out) == Status::limit_exceeded);
    CHECK(expand_message(suite, message, short_dst, std::span<std::uint8_t>{}) ==
          Status::invalid_length);
  }
  CHECK(expand_message(unknown_suite, message, short_dst, out) == Status::internal_error);

  std::vector<std::uint8_t> long_out(xof_max_output_size + 1);
  const std::span<std::uint8_t> view{long_out};
  CHECK(expand_message(Ciphersuite::bls12_381_sha_256, message, short_dst,
                       view.first(xmd_max_output_size + 1)) == Status::limit_exceeded);
  CHECK(expand_message(Ciphersuite::bls12_381_shake_256, message, short_dst, view) ==
        Status::limit_exceeded);
  CHECK(expand_message_xmd_sha256(large, short_dst, out) == Status::limit_exceeded);
  CHECK(expand_message_xmd_sha256(message, long_dst, out) == Status::limit_exceeded);
}

TEST_CASE("hash_to_scalar and hash_to_curve_g1 pass errors on") {
  const std::array<std::uint8_t, max_dst_size + 1> long_dst{};
  Scalar scalar{};
  G1 point{};
  CHECK(hash_to_scalar(Ciphersuite::bls12_381_sha_256, message, long_dst, scalar) ==
        Status::limit_exceeded);
  CHECK(hash_to_scalar(unknown_suite, message, short_dst, scalar) == Status::internal_error);
  CHECK(hash_to_curve_g1(Ciphersuite::bls12_381_sha_256, message, long_dst, point) ==
        Status::limit_exceeded);
  CHECK(hash_to_curve_g1(unknown_suite, message, short_dst, point) == Status::internal_error);
  CHECK(hash_to_curve_g1(Ciphersuite::bls12_381_sha_256, message, {}, point) ==
        Status::invalid_length);
  // The blst wrapper checks the tag again.
  CHECK(hash_to_g1_xmd_sha256(message, long_dst, point) == Status::limit_exceeded);
  CHECK(hash_to_g1_xmd_sha256(message, {}, point) == Status::invalid_length);
}

TEST_CASE("messages_to_scalars checks counts and sizes") {
  Dst api_id{};
  REQUIRE(make_api_id(Ciphersuite::bls12_381_sha_256, api_id) == Status::ok);
  const Ciphersuite suite = Ciphersuite::bls12_381_sha_256;

  std::vector<std::span<const std::uint8_t>> messages(max_messages + 1);
  std::vector<Scalar> scalars(max_messages + 1);
  const std::span<const std::span<const std::uint8_t>> all{messages};
  const std::span<Scalar> out{scalars};
  CHECK(messages_to_scalars(suite, api_id.view(), all, out) == Status::limit_exceeded);
  CHECK(messages_to_scalars(suite, api_id.view(), all.first(2), out.first(3)) ==
        Status::invalid_length);
  CHECK(messages_to_scalars(suite, api_id.view(), all.first(0), out.first(0)) == Status::ok);
  CHECK(messages_to_scalars(suite, api_id.view(), all.first(2), out.first(2)) == Status::ok);

  const std::vector<std::uint8_t> large(max_message_size + 1);
  messages[1] = large;
  CHECK(messages_to_scalars(suite, api_id.view(), all.first(2), out.first(2)) ==
        Status::limit_exceeded);
  messages[1] = std::span<const std::uint8_t>{large}.first(max_message_size);
  CHECK(messages_to_scalars(suite, api_id.view(), all.first(2), out.first(2)) == Status::ok);

  // An api_id that leaves no room for the suffix of the tag.
  const std::array<std::uint8_t, max_dst_size> long_api_id{};
  CHECK(messages_to_scalars(suite, long_api_id, all.first(1), out.first(1)) ==
        Status::limit_exceeded);
  CHECK(messages_to_scalars(unknown_suite, api_id.view(), all.first(1), out.first(1)) ==
        Status::internal_error);
}

TEST_CASE("P1 is the point its definition gives") {
  for (const Ciphersuite suite : suites) {
    G1Affine constant{};
    G1Affine computed{};
    REQUIRE(fixed_point_p1(suite, constant) == Status::ok);
    REQUIRE(compute_p1(suite, computed) == Status::ok);
    bool equal = false;
    REQUIRE(g1_equal(constant, computed, equal) == Status::ok);
    CHECK(equal);
  }
  G1Affine point{};
  CHECK(fixed_point_p1(unknown_suite, point) == Status::internal_error);
  CHECK(compute_p1(unknown_suite, point) == Status::internal_error);
}

TEST_CASE("create_generators checks the size of the list") {
  Dst api_id{};
  REQUIRE(make_api_id(Ciphersuite::bls12_381_shake_256, api_id) == Status::ok);
  const Ciphersuite suite = Ciphersuite::bls12_381_shake_256;
  std::array<G1Affine, 3> generators{};
  const std::span<G1Affine> out{generators};

  GeneratorState state{};
  CHECK(create_generators(suite, api_id.view(), state, out.first(0)) == Status::ok);
  CHECK(state.count == 0);
  CHECK(create_generators(suite, api_id.view(), state, out) == Status::ok);
  CHECK(state.count == 3);

  state.count = max_generators - 2;
  CHECK(create_generators(suite, api_id.view(), state, out) == Status::limit_exceeded);
  CHECK(create_generators(suite, api_id.view(), state, out.first(2)) == Status::ok);
  CHECK(state.count == max_generators);
  CHECK(create_generators(suite, api_id.view(), state, out.first(1)) == Status::limit_exceeded);
  state.count = max_generators + 1;
  CHECK(create_generators(suite, api_id.view(), state, out.first(0)) == Status::limit_exceeded);

  GeneratorState fresh{};
  const std::array<std::uint8_t, max_dst_size> long_api_id{};
  CHECK(create_generators(suite, long_api_id, fresh, out) == Status::limit_exceeded);
  CHECK(create_generators(unknown_suite, api_id.view(), fresh, out) == Status::internal_error);
}
