// One call to proof_gen and proof_verify with all its inputs, shared by the
// proof tests and the fault tests.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <doctest/doctest.h>

#include "core/blst_adapter.hpp"
#include "core/ciphersuite.hpp"
#include "core/limits.hpp"
#include "core/proof.hpp"
#include "core/signature.hpp"
#include "support.hpp"

namespace pybbs::core::testing {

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

}  // namespace pybbs::core::testing
