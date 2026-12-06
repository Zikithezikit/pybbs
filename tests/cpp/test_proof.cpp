#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <doctest/doctest.h>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/codec.hpp"
#include "core/limits.hpp"
#include "core/proof.hpp"
#include "core/signature.hpp"
#include "support.hpp"

using namespace pybbs::core;
using namespace pybbs::core::testing;

namespace {

using Indexes = std::vector<std::size_t>;

// The inputs of one call to proof_gen and proof_verify, with working space.
// After a change to the messages, the indexes or the headers, prepare()
// sizes everything again.
struct ProofCall {
  Ciphersuite suite = Ciphersuite::bls12_381_sha_256;
  std::array<std::uint8_t, scalar_size> secret_key = scalar_octets(7);
  std::array<std::uint8_t, public_key_size> public_key = public_key_of(scalar_of(secret_key));
  std::vector<Octets> message_octets{{}, {1, 2, 3}, Octets(100, 0xa5), {4}, {5, 6}};
  MessageViews messages{message_octets.begin(), message_octets.end()};
  Octets header{0x11, 0x22};
  Octets presentation_header{0x33};
  Indexes indexes{0, 2};
  std::array<std::uint8_t, signature_size> signature{};

  std::vector<G1Affine> generators;
  Octets random_octets;
  std::vector<Scalar> message_scalars;
  std::vector<Scalar> disclosed_scalars;
  std::vector<Scalar> random_scalars;
  Octets scratch;
  Octets proof;

  MessageViews disclosed;
  std::vector<Scalar> commitments;
  std::vector<G1Affine> msm_points;
  std::vector<Scalar> msm_scalars;
  std::vector<std::uint64_t> msm_scratch;

  ProofCall() {
    prepare();
  }

  [[nodiscard]] std::size_t undisclosed() const {
    return messages.size() - indexes.size();
  }

  void prepare() {
    const std::size_t count = messages.size();
    const std::size_t u = undisclosed();
    generators = generators_for(suite, count);
    random_octets.resize(proof_random_octets_size(u));
    std::ranges::generate(random_octets,
                          [next = 1U]() mutable { return static_cast<std::uint8_t>(next += 7U); });
    message_scalars.assign(count, Scalar{});
    disclosed_scalars.assign(indexes.size(), Scalar{});
    random_scalars.assign(u + proof_fixed_random_count, Scalar{});
    scratch.assign(
        proof_scratch_size(count, indexes.size(), header.size(), presentation_header.size()), 0);
    proof.assign(proof_size_floor + (u * scalar_size), 0);
    disclosed.clear();
    for (const std::size_t index : indexes) {
      if (index < count) {
        disclosed.push_back(messages.at(index));
      }
    }
    commitments.assign(u, Scalar{});
    msm_points.assign(count + t2_extra_terms, G1Affine{});
    msm_scalars.assign(count + t2_extra_terms, Scalar{});
    msm_scratch.assign(g1_msm_scratch_size(count + t2_extra_terms), 0);
    sign_messages();
  }

  void sign_messages() {
    std::vector<Scalar> scalars(messages.size());
    Octets sign_scratch(signature_scratch_size(messages.size(), header.size()));
    REQUIRE(sign(suite, secret_key, public_key, generators, header, messages, scalars, sign_scratch,
                 signature) == Status::ok);
  }

  [[nodiscard]] ProofGenWorkspace gen_workspace() {
    return {.random_octets = random_octets,
            .message_scalars = message_scalars,
            .disclosed_scalars = disclosed_scalars,
            .random_scalars = random_scalars,
            .scratch = scratch};
  }

  [[nodiscard]] ProofVerifyWorkspace verify_workspace() {
    return {.disclosed_scalars = disclosed_scalars,
            .commitments = commitments,
            .msm_points = msm_points,
            .msm_scalars = msm_scalars,
            .msm_scratch = msm_scratch,
            .scratch = scratch};
  }

  Status gen() {
    return proof_gen(suite, public_key, signature, generators, header, presentation_header,
                     messages, indexes, gen_workspace(), proof);
  }

  Status verify() {
    return proof_verify(suite, public_key, proof, generators, header, presentation_header,
                        disclosed, indexes, verify_workspace());
  }
};

}  // namespace

TEST_CASE("a proof verifies, and a change to it does not") {
  ProofCall call;
  REQUIRE(call.gen() == Status::ok);
  CHECK(call.verify() == Status::ok);
  // The message scalars and the random scalars are secret.
  CHECK(all_zero(std::as_bytes(std::span{call.message_scalars})));
  CHECK(all_zero(std::as_bytes(std::span{call.random_scalars})));

  call.proof.back() ^= 1U;
  CHECK(call.verify() == Status::verification_failed);
  call.proof.back() ^= 1U;
  call.disclosed.front() = call.messages.at(1);
  CHECK(call.verify() == Status::verification_failed);
  call.disclosed.front() = call.messages.at(0);
  call.presentation_header.push_back(0);
  call.scratch.resize(proof_scratch_size(call.messages.size(), call.indexes.size(),
                                         call.header.size(), call.presentation_header.size()));
  CHECK(call.verify() == Status::verification_failed);
}

TEST_CASE("the same random octets give the same proof, and others another") {
  ProofCall call;
  REQUIRE(call.gen() == Status::ok);
  const Octets first = call.proof;
  REQUIRE(call.gen() == Status::ok);
  CHECK(call.proof == first);
  call.random_octets.front() ^= 1U;
  REQUIRE(call.gen() == Status::ok);
  CHECK(call.proof != first);
  CHECK(call.verify() == Status::ok);
}

TEST_CASE("every disclosure pattern verifies") {
  for (const Indexes& indexes :
       {Indexes{}, Indexes{0}, Indexes{4}, Indexes{1, 3}, Indexes{0, 1, 2, 3, 4}}) {
    CAPTURE(indexes.size());
    ProofCall call;
    call.indexes = indexes;
    call.prepare();
    REQUIRE(call.gen() == Status::ok);
    CHECK(call.proof.size() == proof_size_floor + (call.undisclosed() * scalar_size));
    CHECK(call.verify() == Status::ok);
  }
}

TEST_CASE("a proof over no messages at all") {
  ProofCall call;
  call.messages.clear();
  call.indexes.clear();
  call.prepare();
  REQUIRE(call.gen() == Status::ok);
  CHECK(call.proof.size() == proof_size_floor);
  CHECK(call.verify() == Status::ok);
}

TEST_CASE("a proof over enough messages for the Pippenger path of blst") {
  // blst switches from a windowed method to Pippenger's at 32 points, and
  // the T2 sum of a proof over L messages has L + 3 points.
  for (const std::size_t count : {std::size_t{28}, std::size_t{29}, std::size_t{70}}) {
    CAPTURE(count);
    ProofCall call;
    call.message_octets.assign(count, Octets{});
    for (std::size_t i = 0; i < count; ++i) {
      call.message_octets.at(i).assign(i % 5, static_cast<std::uint8_t>(i));
    }
    call.messages.assign(call.message_octets.begin(), call.message_octets.end());
    call.indexes = {0, 3, count - 1};
    call.prepare();
    REQUIRE(call.gen() == Status::ok);
    CHECK(call.verify() == Status::ok);
    call.disclosed.at(1) = call.messages.at(4);
    CHECK(call.verify() == Status::verification_failed);
  }
}

TEST_CASE("proof_gen verifies the signature first") {
  ProofCall call;
  call.signature.back() ^= 1U;
  CHECK(call.gen() == Status::verification_failed);
  CHECK(all_zero(std::as_bytes(std::span{call.proof})));
  CHECK(all_zero(std::as_bytes(std::span{call.message_scalars})));
  CHECK(all_zero(std::as_bytes(std::span{call.random_scalars})));

  call.signature.back() ^= 1U;
  call.public_key = public_key_of(scalar_of(scalar_octets(8)));
  CHECK(call.gen() == Status::verification_failed);
}

TEST_CASE("proof_gen refuses a malformed signature or public key") {
  ProofCall call;
  call.signature.front() = 0;
  CHECK(call.gen() == Status::invalid_point);
  call.sign_messages();
  std::ranges::copy(r_minus_one, call.signature.begin() + g1_point_size);
  call.signature.back() = 1;  // r
  CHECK(call.gen() == Status::invalid_scalar);
  call.sign_messages();
  call.public_key.front() = 0;
  CHECK(call.gen() == Status::invalid_point);
}

TEST_CASE("proof_gen refuses indexes out of order, repeated or out of range") {
  for (const Indexes& indexes : {Indexes{2, 0}, Indexes{0, 0}, Indexes{0, 5}, Indexes{4, 9}}) {
    CAPTURE(indexes.front());
    ProofCall call;
    call.indexes = indexes;
    CHECK(call.gen() == Status::invalid_index);
    CHECK(call.verify() == Status::invalid_index);
  }
}

TEST_CASE("proof_gen checks every size before it starts") {
  ProofCall call;
  call.generators.pop_back();
  CHECK(call.gen() == Status::invalid_length);
  call.prepare();
  call.random_octets.pop_back();
  CHECK(call.gen() == Status::invalid_length);
  call.prepare();
  call.random_scalars.pop_back();
  CHECK(call.gen() == Status::invalid_length);
  call.prepare();
  call.message_scalars.pop_back();
  CHECK(call.gen() == Status::invalid_length);
  call.prepare();
  call.disclosed_scalars.pop_back();
  CHECK(call.gen() == Status::invalid_length);
  call.prepare();
  call.proof.push_back(0);
  CHECK(call.gen() == Status::invalid_length);
  call.prepare();
  call.scratch.pop_back();
  CHECK(call.gen() == Status::buffer_too_small);
  call.prepare();
  const auto public_key = call.public_key;
  CHECK(proof_gen(call.suite, std::span{public_key}.first(public_key_size - 1), call.signature,
                  call.generators, call.header, call.presentation_header, call.messages,
                  call.indexes, call.gen_workspace(), call.proof) == Status::invalid_length);
  const Octets too_long(max_presentation_header_size + 1);
  CHECK(proof_gen(call.suite, call.public_key, call.signature, call.generators, call.header,
                  too_long, call.messages, call.indexes, call.gen_workspace(),
                  call.proof) == Status::limit_exceeded);
  CHECK(proof_gen(call.suite, call.public_key, call.signature, call.generators, too_long,
                  call.presentation_header, call.messages, call.indexes, call.gen_workspace(),
                  call.proof) == Status::limit_exceeded);
}

TEST_CASE("proof_verify checks the message count of the proof length first") {
  ProofCall call;
  // Everything else is wrong too: the length decides.
  const Octets too_long(max_proof_size + scalar_size);
  const ProofVerifyWorkspace empty{};
  CHECK(proof_verify(call.suite, {}, too_long, {}, {}, {}, call.disclosed, {}, empty) ==
        Status::limit_exceeded);
  const Octets too_short(proof_size_floor - 1);
  CHECK(proof_verify(call.suite, {}, too_short, {}, {}, {}, call.disclosed, {}, empty) ==
        Status::invalid_length);
  // The largest proof leaves no room for a disclosed message.
  const Octets largest(max_proof_size);
  const std::array<std::size_t, 1> one_index{0};
  const MessageViews one_message{call.messages.front()};
  CHECK(proof_verify(call.suite, call.public_key, largest, {}, {}, {}, one_message, one_index,
                     empty) == Status::limit_exceeded);
}

TEST_CASE("proof_verify checks the other inputs and the workspace") {
  ProofCall call;
  REQUIRE(call.gen() == Status::ok);
  call.disclosed.pop_back();
  CHECK(call.verify() == Status::invalid_length);
  call.prepare();
  REQUIRE(call.gen() == Status::ok);
  call.generators.pop_back();
  CHECK(call.verify() == Status::invalid_length);
  call.generators = generators_for(call.suite, call.messages.size());
  call.commitments.pop_back();
  CHECK(call.verify() == Status::invalid_length);
  call.commitments.emplace_back();
  call.msm_points.pop_back();
  CHECK(call.verify() == Status::invalid_length);
  call.msm_points.emplace_back();
  call.msm_scratch.pop_back();
  CHECK(call.verify() == Status::buffer_too_small);
  call.msm_scratch.push_back(0);
  call.scratch.pop_back();
  CHECK(call.verify() == Status::buffer_too_small);
  call.scratch.push_back(0);
  CHECK(call.verify() == Status::ok);
  call.public_key.front() = 0;
  CHECK(call.verify() == Status::invalid_point);
}

TEST_CASE("proof_verify refuses a proof with a bad point or scalar") {
  ProofCall call;
  REQUIRE(call.gen() == Status::ok);
  const Octets good = call.proof;
  // The compressed identity of G1.
  std::ranges::fill(std::span{call.proof}.subspan(g1_point_size, g1_point_size), 0);
  call.proof.at(g1_point_size) = 0xc0;
  CHECK(call.verify() == Status::invalid_point);
  call.proof = good;
  std::ranges::fill(std::span{call.proof}.last(scalar_size), 0);
  CHECK(call.verify() == Status::invalid_scalar);
}

TEST_CASE("proof_verify_init checks the generators and the workspace") {
  ProofCall call;
  REQUIRE(call.gen() == Status::ok);
  Proof decoded{};
  REQUIRE(octets_to_proof(call.proof, decoded, call.commitments) == Status::ok);
  const Dst api_id = api_id_of(call.suite);
  ProofInitResult init{};
  const std::span<const G1Affine> short_generators =
      std::span{call.generators}.first(call.generators.size() - 1);
  CHECK(proof_verify_init(call.suite, call.public_key, decoded, short_generators, call.header,
                          call.indexes, api_id.view(), call.verify_workspace(),
                          init) == Status::invalid_length);
  const Indexes one_index{0};
  CHECK(proof_verify_init(call.suite, call.public_key, decoded, call.generators, call.header,
                          one_index, api_id.view(), call.verify_workspace(),
                          init) == Status::invalid_length);
  call.msm_scalars.pop_back();
  CHECK(proof_verify_init(call.suite, call.public_key, decoded, call.generators, call.header,
                          call.indexes, api_id.view(), call.verify_workspace(),
                          init) == Status::invalid_length);
}

TEST_CASE("check_disclosed_indexes") {
  CHECK(check_disclosed_indexes({}, 0) == Status::ok);
  CHECK(check_disclosed_indexes(Indexes{0, 2}, 3) == Status::ok);
  CHECK(check_disclosed_indexes(Indexes{0, 1, 2}, 3) == Status::ok);
  CHECK(check_disclosed_indexes(Indexes{0}, 0) == Status::invalid_index);
  CHECK(check_disclosed_indexes(Indexes{3}, 3) == Status::invalid_index);
  CHECK(check_disclosed_indexes(Indexes{1, 0}, 3) == Status::invalid_index);
  CHECK(check_disclosed_indexes(Indexes{1, 1}, 3) == Status::invalid_index);
  CHECK(check_disclosed_indexes(Indexes{0, 1, 2, 3}, 3) == Status::invalid_index);
}

TEST_CASE("proof_challenge checks its inputs") {
  ProofCall call;
  REQUIRE(call.gen() == Status::ok);
  Proof decoded{};
  REQUIRE(octets_to_proof(call.proof, decoded, call.commitments) == Status::ok);
  const ProofInitResult init{.a_bar = decoded.a_bar,
                             .b_bar = decoded.b_bar,
                             .d = decoded.d,
                             .t1 = decoded.a_bar,
                             .t2 = decoded.b_bar,
                             .domain = decoded.challenge};
  const Dst api_id = api_id_of(call.suite);
  const std::vector<Scalar> scalars(call.indexes.size(), decoded.challenge);
  Scalar challenge{};
  CHECK(proof_challenge(call.suite, init, call.indexes, scalars, call.presentation_header,
                        api_id.view(), call.scratch, challenge) == Status::ok);
  CHECK(proof_challenge(call.suite, init, call.indexes, std::span{scalars}.first(1),
                        call.presentation_header, api_id.view(), call.scratch,
                        challenge) == Status::invalid_length);
  const std::span<std::uint8_t> short_scratch =
      std::span{call.scratch}.first(challenge_input_size(call.indexes.size(), 1) - 1);
  CHECK(proof_challenge(call.suite, init, call.indexes, scalars, call.presentation_header,
                        api_id.view(), short_scratch, challenge) == Status::buffer_too_small);
  const Octets too_long(max_presentation_header_size + 1);
  CHECK(proof_challenge(call.suite, init, call.indexes, scalars, too_long, api_id.view(),
                        call.scratch, challenge) == Status::limit_exceeded);
  // T1 or T2 of a forged proof can be the identity, and then the proof fails.
  ProofInitResult forged = init;
  forged.t1 = G1Affine{};
  CHECK(proof_challenge(call.suite, forged, call.indexes, scalars, call.presentation_header,
                        api_id.view(), call.scratch, challenge) == Status::invalid_point);
}
