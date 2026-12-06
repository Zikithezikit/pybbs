#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include <doctest/doctest.h>

#include "core/codec.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/serialize.hpp"

using namespace pybbs::core;

namespace {

constexpr auto unknown_suite = static_cast<Ciphersuite>(7);

Scalar scalar_of(const std::uint8_t value) {
  std::array<std::uint8_t, scalar_size> bytes{};
  bytes[scalar_size - 1] = value;
  Scalar scalar{};
  REQUIRE(scalar_from_bytes(bytes, scalar) == Status::ok);
  return scalar;
}

G1Affine base_g1() {
  G1 base{};
  REQUIRE(g1_generator(base) == Status::ok);
  G1Affine affine{};
  REQUIRE(g1_to_affine(base, affine) == Status::ok);
  return affine;
}

}  // namespace

TEST_CASE("the writer refuses what does not fit and writes nothing") {
  std::array<std::uint8_t, 10> buffer{};
  Writer writer{.buffer = buffer};
  const std::array<std::uint8_t, 6> six{1, 2, 3, 4, 5, 6};
  REQUIRE(write_octets(writer, six) == Status::ok);
  CHECK(writer.written().size() == 6);
  CHECK(write_octets(writer, six) == Status::buffer_too_small);
  CHECK(write_uint(writer, 1, 8) == Status::buffer_too_small);
  CHECK(write_scalar(writer, scalar_of(1)) == Status::buffer_too_small);
  CHECK(write_g1(writer, base_g1()) == Status::buffer_too_small);
  CHECK(write_g2(writer, G2Affine{}) == Status::buffer_too_small);
  CHECK(writer.used == 6);
  CHECK(write_uint(writer, 0x0102, 2) == Status::ok);
  CHECK(write_uint(writer, 0xffff, 2) == Status::ok);
  CHECK(buffer == std::array<std::uint8_t, 10>{1, 2, 3, 4, 5, 6, 0x01, 0x02, 0xff, 0xff});
  CHECK(write_octets(writer, {}) == Status::ok);

  writer.used = buffer.size() + 1;
  CHECK(write_octets(writer, {}) == Status::internal_error);
  CHECK(writer.written().empty());
}

TEST_CASE("write_uint is I2OSP") {
  std::array<std::uint8_t, 8> buffer{};
  Writer writer{.buffer = buffer};
  REQUIRE(write_uint(writer, 0x0102030405060708, 8) == Status::ok);
  CHECK(buffer == std::array<std::uint8_t, 8>{1, 2, 3, 4, 5, 6, 7, 8});

  Writer other{.buffer = buffer};
  CHECK(write_uint(other, 1, 0) == Status::internal_error);
  CHECK(write_uint(other, 1, 9) == Status::internal_error);
  // A value that does not fit the width is an error, not a truncation.
  CHECK(write_uint(other, 0x10000, 2) == Status::internal_error);
  CHECK(write_uint(other, 0x100, 1) == Status::internal_error);
  CHECK(other.used == 0);
  CHECK(write_uint(other, 0xff, 1) == Status::ok);
}

TEST_CASE("the writer passes on encoding errors") {
  std::array<std::uint8_t, 200> buffer{};
  Writer writer{.buffer = buffer};
  CHECK(write_g1(writer, G1Affine{}) == Status::invalid_point);
  CHECK(write_g2(writer, G2Affine{}) == Status::invalid_point);
  CHECK(writer.used == 0);
  std::vector<std::uint8_t> large(max_hash_input_size + 1);
  CHECK(write_octets(writer, large) == Status::limit_exceeded);
}

TEST_CASE("keygen checks every length") {
  const Ciphersuite suite = Ciphersuite::bls12_381_sha_256;
  std::vector<std::uint8_t> input(max_key_material_size + 1, 0x5a);
  const std::span<const std::uint8_t> material{input};
  std::vector<std::uint8_t> scratch_buffer(keygen_scratch_size(input.size(), input.size()), 0xee);
  const std::span<std::uint8_t> scratch{scratch_buffer};
  const std::array<std::uint8_t, max_dst_size + 1> dst_buffer{1};
  const std::span<const std::uint8_t> dst{dst_buffer};
  Scalar key{};

  CHECK(keygen(suite, material.first(31), {}, dst.first(8), scratch, key) ==
        Status::invalid_length);
  CHECK(keygen(suite, material, {}, dst.first(8), scratch, key) == Status::limit_exceeded);
  CHECK(keygen(suite, material.first(32), material, dst.first(8), scratch, key) ==
        Status::limit_exceeded);
  CHECK(keygen(suite, material.first(32), {}, dst.first(0), scratch, key) ==
        Status::invalid_length);
  CHECK(keygen(suite, material.first(32), {}, dst, scratch, key) == Status::limit_exceeded);
  CHECK(keygen(suite, material.first(32), material.first(5), dst.first(8), scratch.first(38),
               key) == Status::buffer_too_small);
  CHECK(keygen(suite, material.first(32), material.first(5), dst.first(8), scratch.first(39),
               key) == Status::ok);
  CHECK(keygen(suite, material.first(max_key_material_size), material.first(max_key_info_size),
               dst.first(max_dst_size), scratch, key) == Status::ok);
}

TEST_CASE("keygen wipes its scratch buffer and a key it could not finish") {
  const std::array<std::uint8_t, 32> material{1, 2, 3};
  const std::array<std::uint8_t, 4> dst{'t', 'e', 's', 't'};
  std::array<std::uint8_t, 40> scratch{};
  scratch.fill(0xee);
  Scalar key{};
  REQUIRE(keygen(Ciphersuite::bls12_381_shake_256, material, {}, dst, scratch, key) == Status::ok);
  CHECK(std::ranges::all_of(scratch, [](const std::uint8_t octet) { return octet == 0; }));

  scratch.fill(0xee);
  key = scalar_of(9);
  CHECK(keygen(unknown_suite, material, {}, dst, scratch, key) == Status::internal_error);
  CHECK(std::ranges::all_of(scratch, [](const std::uint8_t octet) { return octet == 0; }));
  std::array<std::uint8_t, scalar_size> encoded{};
  REQUIRE(scalar_to_bytes(key, encoded) == Status::ok);
  CHECK(std::ranges::all_of(encoded, [](const std::uint8_t octet) { return octet == 0; }));

  Dst default_dst{};
  CHECK(default_key_dst(unknown_suite, default_dst) == Status::internal_error);
}

TEST_CASE("sk_to_pk refuses a zero key") {
  G2Affine public_key{};
  CHECK(sk_to_pk(Scalar{}, public_key) == Status::invalid_scalar);
  CHECK(sk_to_pk(scalar_of(1), public_key) == Status::ok);

  // 1 * BP2 is the base point.
  G2 base{};
  REQUIRE(g2_generator(base) == Status::ok);
  G2Affine expected{};
  REQUIRE(g2_to_affine(base, expected) == Status::ok);
  std::array<std::uint8_t, public_key_size> left{};
  std::array<std::uint8_t, public_key_size> right{};
  REQUIRE(pubkey_to_octets(public_key, left) == Status::ok);
  REQUIRE(pubkey_to_octets(expected, right) == Status::ok);
  CHECK(left == right);
}

TEST_CASE("the encoders check their output buffers and their inputs") {
  std::vector<std::uint8_t> large(public_key_size + signature_size);
  const std::span<std::uint8_t> out{large};
  G2Affine public_key{};
  REQUIRE(sk_to_pk(scalar_of(3), public_key) == Status::ok);
  CHECK(pubkey_to_octets(public_key, out.first(public_key_size - 1)) == Status::invalid_length);
  CHECK(pubkey_to_octets(G2Affine{}, out.first(public_key_size)) == Status::invalid_point);
  CHECK(g2_to_bytes(public_key, out.first(g2_point_size + 1)) == Status::invalid_length);
  G2Affine decoded{};
  CHECK(g2_from_bytes(out.first(g2_point_size + 1), decoded) == Status::invalid_length);
  CHECK(octets_to_pubkey(out.first(public_key_size - 1), decoded) == Status::invalid_length);

  const Signature signature{.a = base_g1(), .e = scalar_of(5)};
  CHECK(signature_to_octets(signature, out.first(signature_size + 1)) == Status::invalid_length);
  CHECK(signature_to_octets(Signature{}, out.first(signature_size)) == Status::invalid_point);
  REQUIRE(signature_to_octets(signature, out.first(signature_size)) == Status::ok);
  Signature again{};
  CHECK(octets_to_signature(out.first(signature_size), again) == Status::ok);
  CHECK(octets_to_signature(out.first(signature_size - 1), again) == Status::invalid_length);
}

TEST_CASE("proof lengths") {
  std::size_t count = 99;
  CHECK(proof_undisclosed_count(proof_size_floor - 1, count) == Status::invalid_length);
  CHECK(count == 0);
  CHECK(proof_undisclosed_count(0, count) == Status::invalid_length);
  CHECK(proof_undisclosed_count(proof_size_floor + 1, count) == Status::invalid_length);
  CHECK(proof_undisclosed_count(proof_size_floor, count) == Status::ok);
  CHECK(count == 0);
  CHECK(proof_undisclosed_count(proof_size_floor + (3 * scalar_size), count) == Status::ok);
  CHECK(count == 3);
  CHECK(proof_undisclosed_count(max_proof_size, count) == Status::ok);
  CHECK(count == max_messages);
  CHECK(proof_undisclosed_count(max_proof_size + scalar_size, count) == Status::limit_exceeded);
  CHECK(count == 0);

  std::size_t size = 0;
  CHECK(proof_size(0, size) == Status::ok);
  CHECK(size == proof_size_floor);
  CHECK(proof_size(max_messages, size) == Status::ok);
  CHECK(size == max_proof_size);
  CHECK(proof_size(max_messages + 1, size) == Status::limit_exceeded);
  CHECK(size == 0);
}

TEST_CASE("the proof codec checks its spans") {
  const Proof proof{.a_bar = base_g1(),
                    .b_bar = base_g1(),
                    .d = base_g1(),
                    .e_hat = scalar_of(1),
                    .r1_hat = scalar_of(2),
                    .r3_hat = scalar_of(3),
                    .challenge = scalar_of(4)};
  std::array<Scalar, 2> undisclosed{scalar_of(5), scalar_of(6)};
  std::array<std::uint8_t, proof_size_floor + (3 * scalar_size)> buffer{};
  const std::span<std::uint8_t> out{buffer};
  const std::size_t size = proof_size_floor + (2 * scalar_size);

  CHECK(proof_to_octets(proof, undisclosed, out) == Status::invalid_length);
  CHECK(proof_to_octets(proof, undisclosed, out.first(size - 1)) == Status::invalid_length);
  CHECK(proof_to_octets(Proof{}, undisclosed, out.first(size)) == Status::invalid_point);
  REQUIRE(proof_to_octets(proof, undisclosed, out.first(size)) == Status::ok);

  Proof decoded{};
  std::array<Scalar, 3> scalars{};
  const std::span<Scalar> target{scalars};
  CHECK(octets_to_proof(out.first(size), decoded, target) == Status::buffer_too_small);
  CHECK(octets_to_proof(out.first(size), decoded, target.first(1)) == Status::buffer_too_small);
  CHECK(octets_to_proof(out.first(size - 1), decoded, target.first(2)) == Status::invalid_length);
  REQUIRE(octets_to_proof(out.first(size), decoded, target.first(2)) == Status::ok);

  std::array<std::uint8_t, proof_size_floor + (2 * scalar_size)> again{};
  REQUIRE(proof_to_octets(decoded, target.first(2), again) == Status::ok);
  CHECK(std::ranges::equal(again, out.first(size)));

  const std::vector<Scalar> too_many(max_messages + 1);
  CHECK(proof_to_octets(proof, too_many, out) == Status::limit_exceeded);
}
