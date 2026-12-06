#include "proof.hpp"

#include <array>
#include <string_view>

#include "generators.hpp"
#include "hash.hpp"
#include "secure.hpp"
#include "serialize.hpp"

namespace pybbs::core {

namespace {

constexpr std::string_view hash_to_scalar_suffix = "H2S_";
// Positions of the fixed random scalars (ProofInit, procedure step 2).
constexpr std::size_t r1_position = 0;
constexpr std::size_t r2_position = 1;
constexpr std::size_t e_tilde_position = 2;
constexpr std::size_t r1_tilde_position = 3;
constexpr std::size_t r3_tilde_position = 4;

// The element at position. Every caller has checked the length.
[[nodiscard]] const Scalar& scalar_at(const std::span<const Scalar> scalars,
                                      const std::size_t position) noexcept {
  return scalars.subspan(position).front();
}

// sum = sum + point * scalar, with a constant-time multiplication.
[[nodiscard]] Status add_product_ct(const G1& point, const Scalar& scalar, G1& sum) noexcept {
  Secret<G1> product;
  if (const Status status = g1_mult_ct(point, scalar, product.get()); !is_ok(status)) {
    return status;
  }
  return g1_add(sum, product.get(), sum);
}

// The checks of proof_gen, in the order of their cost.
[[nodiscard]] Status check_gen_sizes(const std::span<const std::uint8_t> public_key,
                                     const std::span<const std::uint8_t> signature,
                                     const std::span<const G1Affine> generators,
                                     const std::span<const std::uint8_t> header,
                                     const std::span<const std::uint8_t> presentation_header,
                                     const std::span<const std::span<const std::uint8_t>> messages,
                                     const std::span<const std::size_t> disclosed_indexes,
                                     const ProofGenWorkspace& workspace,
                                     const std::span<const std::uint8_t> proof) noexcept {
  if (public_key.size() != public_key_size || signature.size() != signature_size) {
    return Status::invalid_length;
  }
  if (header.size() > max_header_size ||
      presentation_header.size() > max_presentation_header_size) {
    return Status::limit_exceeded;
  }
  if (const Status status = check_messages(messages); !is_ok(status)) {
    return status;
  }
  if (const Status status = check_disclosed_indexes(disclosed_indexes, messages.size());
      !is_ok(status)) {
    return status;
  }
  const std::size_t undisclosed = messages.size() - disclosed_indexes.size();
  std::size_t expected_proof_size = 0;
  if (const Status status = proof_size(undisclosed, expected_proof_size); !is_ok(status)) {
    return status;
  }
  if (proof.size() != expected_proof_size || generators.size() != messages.size() + 1 ||
      workspace.message_scalars.size() != messages.size() ||
      workspace.disclosed_scalars.size() != disclosed_indexes.size() ||
      workspace.random_scalars.size() != undisclosed + proof_fixed_random_count ||
      workspace.random_octets.size() != proof_random_octets_size(undisclosed)) {
    return Status::invalid_length;
  }
  if (workspace.scratch.size() < proof_scratch_size(messages.size(), disclosed_indexes.size(),
                                                    header.size(), presentation_header.size())) {
    return Status::buffer_too_small;
  }
  return Status::ok;
}

// calculate_random_scalars: each run of expand_len octets, reduced modulo r.
// A result of zero (probability about 2^-255) is reported as an internal
// error rather than used.
[[nodiscard]] Status random_scalars_from(const std::span<const std::uint8_t> octets,
                                         const std::span<Scalar> out) noexcept {
  if (octets.size() != out.size() * expand_len) {
    return Status::invalid_length;
  }
  std::span<const std::uint8_t> rest = octets;
  for (Scalar& scalar : out) {
    if (const Status status = scalar_from_wide_bytes(rest.first(expand_len), scalar);
        !is_ok(status)) {
      return Status::internal_error;
    }
    rest = rest.subspan(expand_len);
  }
  return Status::ok;
}

// Steps 5 to 7 of ProofInit: D = B * r2, Abar = A * (r1 * r2) and
// Bbar = D * r1 - Abar * e.
[[nodiscard]] Status blind_signature(const Signature& signature, const G1& b,
                                     const std::span<const Scalar> random, G1& d, G1& a_bar,
                                     G1& b_bar) noexcept {
  const Scalar& r1 = scalar_at(random, r1_position);
  const Scalar& r2 = scalar_at(random, r2_position);
  if (const Status status = g1_mult_ct(b, r2, d); !is_ok(status)) {
    return status;
  }
  Secret<Scalar> r1_r2;
  if (const Status status = scalar_mul_ct(r1, r2, r1_r2.get()); !is_ok(status)) {
    return Status::internal_error;
  }
  Secret<G1> a;
  if (const Status status = g1_from_affine(signature.a, a.get()); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_mult_ct(a.get(), r1_r2.get(), a_bar); !is_ok(status)) {
    return status;
  }
  Secret<G1> a_bar_e;
  if (const Status status = g1_mult_ct(a_bar, signature.e, a_bar_e.get()); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_negate(a_bar_e.get()); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_mult_ct(d, r1, b_bar); !is_ok(status)) {
    return status;
  }
  return g1_add(b_bar, a_bar_e.get(), b_bar);
}

// Step 9 of ProofInit: T2 = D * r3~ + H_j1 * m~_j1 + ... + H_jU * m~_jU.
[[nodiscard]] Status commit_undisclosed(const G1& d, const std::span<const G1Affine> generators,
                                        const std::span<const std::size_t> disclosed_indexes,
                                        const std::span<const Scalar> random, G1& t2) noexcept {
  if (const Status status = g1_mult_ct(d, scalar_at(random, r3_tilde_position), t2);
      !is_ok(status)) {
    return status;
  }
  auto next_disclosed = disclosed_indexes.begin();
  auto m_tilde = random.subspan(proof_fixed_random_count).begin();
  std::size_t index = 0;
  for (const G1Affine& generator : generators.subspan(1)) {
    if (next_disclosed != disclosed_indexes.end() && *next_disclosed == index) {
      ++next_disclosed;
    } else {
      G1 point{};
      if (const Status status = g1_from_affine(generator, point); !is_ok(status)) {
        return status;
      }
      if (const Status status = add_product_ct(point, *m_tilde, t2); !is_ok(status)) {
        return status;
      }
      ++m_tilde;
    }
    ++index;
  }
  return Status::ok;
}

// ProofInit after the domain and B: the five points of the result.
[[nodiscard]] Status proof_init(const Signature& signature, const G1& b,
                                const std::span<const G1Affine> generators,
                                const std::span<const std::size_t> disclosed_indexes,
                                const std::span<const Scalar> random,
                                ProofInitResult& out) noexcept {
  G1 d{};
  G1 a_bar{};
  G1 b_bar{};
  if (const Status status = blind_signature(signature, b, random, d, a_bar, b_bar);
      !is_ok(status)) {
    return status;
  }
  // T1 = Abar * e~ + D * r1~.
  G1 t1{};
  if (const Status status = g1_mult_ct(a_bar, scalar_at(random, e_tilde_position), t1);
      !is_ok(status)) {
    return status;
  }
  if (const Status status = add_product_ct(d, scalar_at(random, r1_tilde_position), t1);
      !is_ok(status)) {
    return status;
  }
  G1 t2{};
  if (const Status status = commit_undisclosed(d, generators, disclosed_indexes, random, t2);
      !is_ok(status)) {
    return status;
  }
  Status status = g1_to_affine(a_bar, out.a_bar);
  status = is_ok(status) ? g1_to_affine(b_bar, out.b_bar) : status;
  status = is_ok(status) ? g1_to_affine(d, out.d) : status;
  status = is_ok(status) ? g1_to_affine(t1, out.t1) : status;
  return is_ok(status) ? g1_to_affine(t2, out.t2) : status;
}

// The scalars of the disclosed messages, in the order of their indexes.
[[nodiscard]] Status copy_disclosed(const std::span<const Scalar> messages,
                                    const std::span<const std::size_t> disclosed_indexes,
                                    const std::span<Scalar> out) noexcept {
  if (out.size() != disclosed_indexes.size()) {
    return Status::invalid_length;
  }
  auto target = out.begin();
  for (const std::size_t index : disclosed_indexes) {
    if (index >= messages.size()) {
      return Status::invalid_index;
    }
    *target = scalar_at(messages, index);
    ++target;
  }
  return Status::ok;
}

// Step 5 of ProofFinalize, in place: m~_j becomes m^_j = m~_j + m_j * c.
[[nodiscard]] Status respond_undisclosed(const std::span<const Scalar> messages,
                                         const std::span<const std::size_t> disclosed_indexes,
                                         const Scalar& challenge,
                                         const std::span<Scalar> m_tilde) noexcept {
  auto next_disclosed = disclosed_indexes.begin();
  auto response = m_tilde.begin();
  std::size_t index = 0;
  for (const Scalar& message : messages) {
    if (next_disclosed != disclosed_indexes.end() && *next_disclosed == index) {
      ++next_disclosed;
    } else {
      Secret<Scalar> product;
      Secret<Scalar> sum;
      if (!is_ok(scalar_mul_ct(message, challenge, product.get())) ||
          !is_ok(scalar_add_ct(*response, product.get(), sum.get()))) {
        return Status::internal_error;
      }
      *response = sum.get();
      ++response;
    }
    ++index;
  }
  return Status::ok;
}

// out = tilde + factor * challenge, or tilde - factor * challenge. A result
// of zero cannot be encoded and is reported as an internal error.
[[nodiscard]] Status response(const Scalar& tilde, const Scalar& factor, const Scalar& challenge,
                              const bool subtract, Scalar& out) noexcept {
  Secret<Scalar> product;
  if (!is_ok(scalar_mul_ct(factor, challenge, product.get()))) {
    return Status::internal_error;
  }
  const Status status = subtract ? scalar_sub_ct(tilde, product.get(), out)
                                 : scalar_add_ct(tilde, product.get(), out);
  return is_ok(status) ? Status::ok : Status::internal_error;
}

// ProofFinalize.
[[nodiscard]] Status proof_finalize(const Signature& signature,
                                    const std::span<const Scalar> messages,
                                    const std::span<const std::size_t> disclosed_indexes,
                                    const std::span<Scalar> random, const ProofInitResult& init,
                                    const Scalar& challenge,
                                    const std::span<std::uint8_t> out) noexcept {
  Proof proof{
      .a_bar = init.a_bar,
      .b_bar = init.b_bar,
      .d = init.d,
      .e_hat = {},
      .r1_hat = {},
      .r3_hat = {},
      .challenge = challenge,
  };
  Secret<Scalar> r3;
  if (const Status status = scalar_inverse_ct(scalar_at(random, r2_position), r3.get());
      !is_ok(status)) {
    return status;
  }
  if (const Status status =
          response(scalar_at(random, e_tilde_position), signature.e, challenge, false, proof.e_hat);
      !is_ok(status)) {
    return status;
  }
  if (const Status status = response(scalar_at(random, r1_tilde_position),
                                     scalar_at(random, r1_position), challenge, true, proof.r1_hat);
      !is_ok(status)) {
    return status;
  }
  if (const Status status =
          response(scalar_at(random, r3_tilde_position), r3.get(), challenge, true, proof.r3_hat);
      !is_ok(status)) {
    return status;
  }
  const std::span<Scalar> m_hat = random.subspan(proof_fixed_random_count);
  if (const Status status = respond_undisclosed(messages, disclosed_indexes, challenge, m_hat);
      !is_ok(status)) {
    return status;
  }
  return proof_to_octets(proof, m_hat, out);
}

// The signature, decoded and verified against the messages: CoreVerify
// after the domain, with B kept for ProofInit.
[[nodiscard]] Status verified_signature(const Ciphersuite suite,
                                        const std::span<const std::uint8_t> public_key,
                                        const std::span<const std::uint8_t> signature,
                                        const std::span<const G1Affine> generators,
                                        const Scalar& domain,
                                        const std::span<const Scalar> messages, Signature& decoded,
                                        G1& b) noexcept {
  if (const Status status = octets_to_signature(signature, decoded); !is_ok(status)) {
    return status;
  }
  G2Affine w{};
  if (const Status status = octets_to_pubkey(public_key, w); !is_ok(status)) {
    return status;
  }
  if (const Status status = compute_b(suite, generators, domain, messages, b); !is_ok(status)) {
    return status;
  }
  return check_signature_pairing(w, decoded, b);
}

// proof_gen after the size checks.
[[nodiscard]] Status proof_gen_steps(const Ciphersuite suite,
                                     const std::span<const std::uint8_t> public_key,
                                     const std::span<const std::uint8_t> signature,
                                     const std::span<const G1Affine> generators,
                                     const std::span<const std::uint8_t> header,
                                     const std::span<const std::uint8_t> presentation_header,
                                     const std::span<const std::span<const std::uint8_t>> messages,
                                     const std::span<const std::size_t> disclosed_indexes,
                                     const ProofGenWorkspace& workspace,
                                     const std::span<std::uint8_t> proof) noexcept {
  Dst api_id{};
  if (const Status status = make_api_id(suite, api_id); !is_ok(status)) {
    return status;
  }
  if (const Status status =
          messages_to_scalars(suite, api_id.view(), messages, workspace.message_scalars);
      !is_ok(status)) {
    return status;
  }
  Secret<Signature> decoded;
  Secret<G1> b;
  ProofInitResult init{};
  if (const Status status = calculate_domain(suite, public_key, generators, header, api_id.view(),
                                             workspace.scratch, init.domain);
      !is_ok(status)) {
    return status;
  }
  if (const Status status =
          verified_signature(suite, public_key, signature, generators, init.domain,
                             workspace.message_scalars, decoded.get(), b.get());
      !is_ok(status)) {
    return status;
  }
  if (const Status status = random_scalars_from(workspace.random_octets, workspace.random_scalars);
      !is_ok(status)) {
    return status;
  }
  if (const Status status = proof_init(decoded.get(), b.get(), generators, disclosed_indexes,
                                       workspace.random_scalars, init);
      !is_ok(status)) {
    return status;
  }
  if (const Status status =
          copy_disclosed(workspace.message_scalars, disclosed_indexes, workspace.disclosed_scalars);
      !is_ok(status)) {
    return status;
  }
  Scalar challenge{};
  if (const Status status =
          proof_challenge(suite, init, disclosed_indexes, workspace.disclosed_scalars,
                          presentation_header, api_id.view(), workspace.scratch, challenge);
      !is_ok(status)) {
    return status;
  }
  return proof_finalize(decoded.get(), workspace.message_scalars, disclosed_indexes,
                        workspace.random_scalars, init, challenge, proof);
}

// The checks of proof_verify, in the order of their cost. The first one is
// the message count the proof length implies.
[[nodiscard]] Status check_verify_sizes(
    const std::span<const std::uint8_t> public_key, const std::span<const std::uint8_t> proof,
    const std::span<const G1Affine> generators, const std::span<const std::uint8_t> header,
    const std::span<const std::uint8_t> presentation_header,
    const std::span<const std::span<const std::uint8_t>> disclosed_messages,
    const std::span<const std::size_t> disclosed_indexes,
    const ProofVerifyWorkspace& workspace) noexcept {
  std::size_t undisclosed = 0;
  if (const Status status = proof_undisclosed_count(proof.size(), undisclosed); !is_ok(status)) {
    return status;
  }
  if (public_key.size() != public_key_size ||
      disclosed_messages.size() != disclosed_indexes.size()) {
    return Status::invalid_length;
  }
  if (header.size() > max_header_size ||
      presentation_header.size() > max_presentation_header_size ||
      disclosed_indexes.size() > max_messages - undisclosed) {
    return Status::limit_exceeded;
  }
  const std::size_t message_count = undisclosed + disclosed_indexes.size();
  if (const Status status = check_messages(disclosed_messages); !is_ok(status)) {
    return status;
  }
  if (const Status status = check_disclosed_indexes(disclosed_indexes, message_count);
      !is_ok(status)) {
    return status;
  }
  if (generators.size() != message_count + 1 ||
      workspace.disclosed_scalars.size() != disclosed_indexes.size() ||
      workspace.commitments.size() != undisclosed ||
      workspace.msm_points.size() != message_count + t2_extra_terms ||
      workspace.msm_scalars.size() != message_count + t2_extra_terms) {
    return Status::invalid_length;
  }
  if (workspace.msm_scratch.size() < g1_msm_scratch_size(message_count + t2_extra_terms) ||
      workspace.scratch.size() < proof_scratch_size(message_count, disclosed_indexes.size(),
                                                    header.size(), presentation_header.size())) {
    return Status::buffer_too_small;
  }
  return Status::ok;
}

// The terms of T2 in ProofVerifyInit, merged into one multi-scalar
// multiplication: Bv * c + D * r3^ + H_j1 * cm_1 + ... with
// Bv = P1 + Q_1 * domain + H_i1 * msg_i1 + ... becomes P1 * c +
// Q_1 * (c * domain) + H_i * (c * msg_i) for each disclosed i +
// H_j * cm_j for each undisclosed j + D * r3^.
[[nodiscard]] Status t2_terms(const Ciphersuite suite, const Proof& proof, const Scalar& domain,
                              const std::span<const G1Affine> generators,
                              const std::span<const std::size_t> disclosed_indexes,
                              const ProofVerifyWorkspace& workspace) noexcept {
  if (const Status status = fixed_point_p1(suite, workspace.msm_points.front()); !is_ok(status)) {
    return status;
  }
  std::ranges::copy(generators, workspace.msm_points.subspan(1).begin());
  workspace.msm_points.back() = proof.d;
  workspace.msm_scalars.front() = proof.challenge;
  workspace.msm_scalars.back() = proof.r3_hat;
  const std::span<Scalar> generator_scalars = workspace.msm_scalars.subspan(1, generators.size());
  if (const Status status = scalar_mul_ct(proof.challenge, domain, generator_scalars.front());
      !is_ok(status)) {
    return Status::internal_error;
  }
  auto next_disclosed = disclosed_indexes.begin();
  auto disclosed = workspace.disclosed_scalars.begin();
  auto commitment = workspace.commitments.begin();
  std::size_t index = 0;
  for (Scalar& scalar : generator_scalars.subspan(1)) {
    if (next_disclosed != disclosed_indexes.end() && *next_disclosed == index) {
      if (const Status status = scalar_mul_ct(proof.challenge, *disclosed, scalar);
          !is_ok(status)) {
        return Status::internal_error;
      }
      ++next_disclosed;
      ++disclosed;
    } else {
      scalar = *commitment;
      ++commitment;
    }
    ++index;
  }
  return Status::ok;
}

// Step 6 of CoreProofVerify: h(Abar, W) * h(Bbar, -BP2) is the identity of
// GT. Bbar is negated instead of BP2.
[[nodiscard]] Status check_proof_pairing(const G2Affine& w, const Proof& proof) noexcept {
  G1 b_bar{};
  if (const Status status = g1_from_affine(proof.b_bar, b_bar); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_negate(b_bar); !is_ok(status)) {
    return status;
  }
  G1Affine minus_b_bar{};
  if (const Status status = g1_to_affine(b_bar, minus_b_bar); !is_ok(status)) {
    return status;
  }
  G2 base{};
  G2Affine base_affine{};
  if (const Status status = g2_generator(base); !is_ok(status)) {
    return status;
  }
  if (const Status status = g2_to_affine(base, base_affine); !is_ok(status)) {
    return status;
  }
  bool is_one = false;
  if (const Status status =
          pairing_product_is_one(proof.a_bar, w, minus_b_bar, base_affine, is_one);
      !is_ok(status)) {
    return status;
  }
  return is_one ? Status::ok : Status::verification_failed;
}

}  // namespace

Status check_disclosed_indexes(const std::span<const std::size_t> indexes,
                               const std::size_t message_count) noexcept {
  if (indexes.size() > message_count) {
    return Status::invalid_index;
  }
  std::size_t lowest = 0;
  for (const std::size_t index : indexes) {
    if (index < lowest || index >= message_count) {
      return Status::invalid_index;
    }
    lowest = index + 1;
  }
  return Status::ok;
}

Status proof_challenge(const Ciphersuite suite, const ProofInitResult& init,
                       const std::span<const std::size_t> disclosed_indexes,
                       const std::span<const Scalar> disclosed_messages,
                       const std::span<const std::uint8_t> presentation_header,
                       const std::span<const std::uint8_t> api_id,
                       const std::span<std::uint8_t> scratch, Scalar& challenge) noexcept {
  if (disclosed_indexes.size() != disclosed_messages.size()) {
    return Status::invalid_length;
  }
  if (disclosed_indexes.size() > max_messages ||
      presentation_header.size() > max_presentation_header_size) {
    return Status::limit_exceeded;
  }
  Writer writer{.buffer = scratch};
  if (const Status status = write_uint(writer, disclosed_indexes.size(), length_prefix_size);
      !is_ok(status)) {
    return status;
  }
  auto message = disclosed_messages.begin();
  for (const std::size_t index : disclosed_indexes) {
    if (const Status status = write_uint(writer, index, length_prefix_size); !is_ok(status)) {
      return status;
    }
    if (const Status status = write_scalar(writer, *message); !is_ok(status)) {
      return status;
    }
    ++message;
  }
  for (const G1Affine& point : {init.a_bar, init.b_bar, init.d, init.t1, init.t2}) {
    // T1 or T2 of a forged proof can be the identity, which has no encoding
    // here. Such a proof fails.
    if (const Status status = write_g1(writer, point); !is_ok(status)) {
      return status;
    }
  }
  if (const Status status = write_scalar(writer, init.domain); !is_ok(status)) {
    return status;
  }
  if (const Status status = write_uint(writer, presentation_header.size(), length_prefix_size);
      !is_ok(status)) {
    return status;
  }
  if (const Status status = write_octets(writer, presentation_header); !is_ok(status)) {
    return status;
  }
  Dst dst{};
  if (const Status status = make_dst(api_id, hash_to_scalar_suffix, dst); !is_ok(status)) {
    return status;
  }
  return hash_to_scalar(suite, writer.written(), dst.view(), challenge);
}

Status proof_gen(const Ciphersuite suite, const std::span<const std::uint8_t> public_key,
                 const std::span<const std::uint8_t> signature,
                 const std::span<const G1Affine> generators,
                 const std::span<const std::uint8_t> header,
                 const std::span<const std::uint8_t> presentation_header,
                 const std::span<const std::span<const std::uint8_t>> messages,
                 const std::span<const std::size_t> disclosed_indexes,
                 const ProofGenWorkspace& workspace, const std::span<std::uint8_t> proof) noexcept {
  if (const Status status =
          check_gen_sizes(public_key, signature, generators, header, presentation_header, messages,
                          disclosed_indexes, workspace, proof);
      !is_ok(status)) {
    return status;
  }
  const Status status =
      proof_gen_steps(suite, public_key, signature, generators, header, presentation_header,
                      messages, disclosed_indexes, workspace, proof);
  secure_wipe(std::as_writable_bytes(workspace.message_scalars));
  secure_wipe(std::as_writable_bytes(workspace.random_scalars));
  if (!is_ok(status)) {
    secure_wipe(std::as_writable_bytes(proof));
  }
  return status;
}

Status proof_verify_init(const Ciphersuite suite, const std::span<const std::uint8_t> public_key,
                         const Proof& proof, const std::span<const G1Affine> generators,
                         const std::span<const std::uint8_t> header,
                         const std::span<const std::size_t> disclosed_indexes,
                         const std::span<const std::uint8_t> api_id,
                         const ProofVerifyWorkspace& workspace, ProofInitResult& out) noexcept {
  const std::size_t message_count =
      workspace.disclosed_scalars.size() + workspace.commitments.size();
  if (generators.size() != message_count + 1 ||
      disclosed_indexes.size() != workspace.disclosed_scalars.size() ||
      workspace.msm_points.size() != message_count + t2_extra_terms ||
      workspace.msm_scalars.size() != message_count + t2_extra_terms) {
    return Status::invalid_length;
  }
  if (const Status status = calculate_domain(suite, public_key, generators, header, api_id,
                                             workspace.scratch, out.domain);
      !is_ok(status)) {
    return status;
  }
  // T1 = Bbar * c + Abar * e^ + D * r1^.
  const std::array<G1Affine, 3> t1_points{proof.b_bar, proof.a_bar, proof.d};
  const std::array<Scalar, 3> t1_scalars{proof.challenge, proof.e_hat, proof.r1_hat};
  G1 t1{};
  if (const Status status = g1_msm_vartime(t1_points, t1_scalars, workspace.msm_scratch, t1);
      !is_ok(status)) {
    return status;
  }
  if (const Status status =
          t2_terms(suite, proof, out.domain, generators, disclosed_indexes, workspace);
      !is_ok(status)) {
    return status;
  }
  G1 t2{};
  if (const Status status =
          g1_msm_vartime(workspace.msm_points, workspace.msm_scalars, workspace.msm_scratch, t2);
      !is_ok(status)) {
    return status;
  }
  out.a_bar = proof.a_bar;
  out.b_bar = proof.b_bar;
  out.d = proof.d;
  if (const Status status = g1_to_affine(t1, out.t1); !is_ok(status)) {
    return status;
  }
  return g1_to_affine(t2, out.t2);
}

Status proof_verify(const Ciphersuite suite, const std::span<const std::uint8_t> public_key,
                    const std::span<const std::uint8_t> proof,
                    const std::span<const G1Affine> generators,
                    const std::span<const std::uint8_t> header,
                    const std::span<const std::uint8_t> presentation_header,
                    const std::span<const std::span<const std::uint8_t>> disclosed_messages,
                    const std::span<const std::size_t> disclosed_indexes,
                    const ProofVerifyWorkspace& workspace) noexcept {
  if (const Status status =
          check_verify_sizes(public_key, proof, generators, header, presentation_header,
                             disclosed_messages, disclosed_indexes, workspace);
      !is_ok(status)) {
    return status;
  }
  Proof decoded{};
  if (const Status status = octets_to_proof(proof, decoded, workspace.commitments);
      !is_ok(status)) {
    return status;
  }
  G2Affine w{};
  if (const Status status = octets_to_pubkey(public_key, w); !is_ok(status)) {
    return status;
  }
  Dst api_id{};
  if (const Status status = make_api_id(suite, api_id); !is_ok(status)) {
    return status;
  }
  if (const Status status = messages_to_scalars(suite, api_id.view(), disclosed_messages,
                                                workspace.disclosed_scalars);
      !is_ok(status)) {
    return status;
  }
  ProofInitResult init{};
  if (const Status status = proof_verify_init(suite, public_key, decoded, generators, header,
                                              disclosed_indexes, api_id.view(), workspace, init);
      !is_ok(status)) {
    return status;
  }
  Scalar challenge{};
  if (const Status status =
          proof_challenge(suite, init, disclosed_indexes, workspace.disclosed_scalars,
                          presentation_header, api_id.view(), workspace.scratch, challenge);
      !is_ok(status)) {
    return status;
  }
  bool same = false;
  if (const Status status = scalar_equal(challenge, decoded.challenge, same); !is_ok(status)) {
    return status;
  }
  if (!same) {
    return Status::verification_failed;
  }
  return check_proof_pairing(w, decoded);
}

}  // namespace pybbs::core
