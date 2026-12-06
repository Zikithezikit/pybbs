#include "signature.hpp"

#include <algorithm>
#include <array>
#include <string_view>

#include "declassify.hpp"
#include "generators.hpp"
#include "hash.hpp"
#include "keys.hpp"
#include "secure.hpp"
#include "serialize.hpp"

namespace pybbs::core {

namespace {

constexpr std::string_view hash_to_scalar_suffix = "H2S_";

// sum = sum + point * scalar, with a constant-time multiplication.
[[nodiscard]] Status add_product_ct(const G1Affine& point, const Scalar& scalar, G1& sum) noexcept {
  G1 base{};
  if (const Status status = g1_from_affine(point, base); !is_ok(status)) {
    return status;
  }
  Secret<G1> product;
  if (const Status status = g1_mult_ct(base, scalar, product.get()); !is_ok(status)) {
    return status;
  }
  return g1_add(sum, product.get(), sum);
}

// The checks sign and verify share, in the order of their cost.
[[nodiscard]] Status check_sizes(const std::span<const std::uint8_t> public_key,
                                 const std::span<const G1Affine> generators,
                                 const std::span<const std::uint8_t> header,
                                 const std::span<const std::span<const std::uint8_t>> messages,
                                 const std::span<const Scalar> message_scalars,
                                 const std::span<const std::uint8_t> scratch) noexcept {
  if (public_key.size() != public_key_size) {
    return Status::invalid_length;
  }
  if (header.size() > max_header_size) {
    return Status::limit_exceeded;
  }
  if (const Status status = check_messages(messages); !is_ok(status)) {
    return status;
  }
  if (generators.size() != messages.size() + 1 || message_scalars.size() != messages.size()) {
    return Status::invalid_length;
  }
  if (scratch.size() < signature_scratch_size(messages.size(), header.size())) {
    return Status::buffer_too_small;
  }
  return Status::ok;
}

// Step 2 of CoreSign: e = hash_to_scalar(serialize((SK, ...messages,
// domain)), api_id || "H2S_"). The caller wipes scratch.
[[nodiscard]] Status signature_scalar(const Ciphersuite suite, const Scalar& secret_key,
                                      const std::span<const Scalar> messages, const Scalar& domain,
                                      const std::span<const std::uint8_t> api_id,
                                      const std::span<std::uint8_t> scratch, Scalar& e) noexcept {
  Writer writer{.buffer = scratch};
  if (const Status status = write_scalar(writer, secret_key); !is_ok(status)) {
    return status;
  }
  for (const Scalar& message : messages) {
    if (const Status status = write_scalar(writer, message); !is_ok(status)) {
      return status;
    }
  }
  if (const Status status = write_scalar(writer, domain); !is_ok(status)) {
    return status;
  }
  Dst dst{};
  if (const Status status = make_dst(api_id, hash_to_scalar_suffix, dst); !is_ok(status)) {
    return status;
  }
  return hash_to_scalar(suite, writer.written(), dst.view(), e);
}

// Steps 1 to 5 of CoreSign.
[[nodiscard]] Status core_sign_steps(const Ciphersuite suite, const Scalar& secret_key,
                                     const std::span<const std::uint8_t> public_key,
                                     const std::span<const G1Affine> generators,
                                     const std::span<const std::uint8_t> header,
                                     const std::span<const Scalar> messages,
                                     const std::span<const std::uint8_t> api_id,
                                     const std::span<std::uint8_t> scratch,
                                     Signature& out) noexcept {
  Scalar domain{};
  if (const Status status =
          calculate_domain(suite, public_key, generators, header, api_id, scratch, domain);
      !is_ok(status)) {
    return status;
  }
  Scalar e{};
  if (const Status status =
          signature_scalar(suite, secret_key, messages, domain, api_id, scratch, e);
      !is_ok(status)) {
    return status;
  }
  Secret<G1> b;
  if (const Status status = compute_b(suite, generators, domain, messages, b.get());
      !is_ok(status)) {
    return status;
  }
  return finish_signature(secret_key, e, b.get(), out);
}

// The part of sign that works on the decoded secret key.
[[nodiscard]] Status sign_with_key(const Ciphersuite suite, const Scalar& secret_key,
                                   const std::span<const std::uint8_t> public_key,
                                   const std::span<const G1Affine> generators,
                                   const std::span<const std::uint8_t> header,
                                   const std::span<const std::span<const std::uint8_t>> messages,
                                   const std::span<Scalar> message_scalars,
                                   const std::span<std::uint8_t> scratch,
                                   const std::span<std::uint8_t> signature) noexcept {
  G2Affine w{};
  if (const Status status = sk_to_pk(secret_key, w); !is_ok(status)) {
    return status;
  }
  std::array<std::uint8_t, public_key_size> encoded{};
  if (const Status status = pubkey_to_octets(w, encoded); !is_ok(status)) {
    return status;
  }
  // Both sides of this comparison are public.
  declassify(encoded);
  if (!std::ranges::equal(encoded, public_key)) {
    return Status::key_mismatch;
  }
  Dst api_id{};
  if (const Status status = make_api_id(suite, api_id); !is_ok(status)) {
    return status;
  }
  if (const Status status = messages_to_scalars(suite, api_id.view(), messages, message_scalars);
      !is_ok(status)) {
    return status;
  }
  Signature result{};
  if (const Status status = core_sign(suite, secret_key, public_key, generators, header,
                                      message_scalars, api_id.view(), scratch, result);
      !is_ok(status)) {
    return status;
  }
  return signature_to_octets(result, signature);
}

}  // namespace

Status check_messages(const std::span<const std::span<const std::uint8_t>> messages) noexcept {
  if (messages.size() > max_messages) {
    return Status::limit_exceeded;
  }
  std::size_t total = 0;
  for (const std::span<const std::uint8_t> message : messages) {
    if (message.size() > max_message_size) {
      return Status::limit_exceeded;
    }
    // No overflow: total is at most max_total_message_size here.
    total += message.size();
    if (total > max_total_message_size) {
      return Status::limit_exceeded;
    }
  }
  return Status::ok;
}

Status calculate_domain(const Ciphersuite suite, const std::span<const std::uint8_t> public_key,
                        const std::span<const G1Affine> generators,
                        const std::span<const std::uint8_t> header,
                        const std::span<const std::uint8_t> api_id,
                        const std::span<std::uint8_t> scratch, Scalar& domain) noexcept {
  if (public_key.size() != public_key_size || generators.empty()) {
    return Status::invalid_length;
  }
  if (generators.size() > max_generators || header.size() > max_header_size) {
    return Status::limit_exceeded;
  }
  Writer writer{.buffer = scratch};
  if (const Status status = write_octets(writer, public_key); !is_ok(status)) {
    return status;
  }
  if (const Status status = write_uint(writer, generators.size() - 1, length_prefix_size);
      !is_ok(status)) {
    return status;
  }
  for (const G1Affine& generator : generators) {
    if (const Status status = write_g1(writer, generator); !is_ok(status)) {
      return status;
    }
  }
  if (const Status status = write_octets(writer, api_id); !is_ok(status)) {
    return status;
  }
  if (const Status status = write_uint(writer, header.size(), length_prefix_size); !is_ok(status)) {
    return status;
  }
  if (const Status status = write_octets(writer, header); !is_ok(status)) {
    return status;
  }
  Dst dst{};
  if (const Status status = make_dst(api_id, hash_to_scalar_suffix, dst); !is_ok(status)) {
    return status;
  }
  return hash_to_scalar(suite, writer.written(), dst.view(), domain);
}

Status compute_b(const Ciphersuite suite, const std::span<const G1Affine> generators,
                 const Scalar& domain, const std::span<const Scalar> messages, G1& b) noexcept {
  if (generators.size() != messages.size() + 1) {
    return Status::invalid_length;
  }
  if (messages.size() > max_messages) {
    return Status::limit_exceeded;
  }
  G1Affine p1{};
  if (const Status status = fixed_point_p1(suite, p1); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_from_affine(p1, b); !is_ok(status)) {
    return status;
  }
  if (const Status status = add_product_ct(generators.front(), domain, b); !is_ok(status)) {
    return status;
  }
  auto generator = generators.begin();
  for (const Scalar& message : messages) {
    ++generator;
    if (const Status status = add_product_ct(*generator, message, b); !is_ok(status)) {
      return status;
    }
  }
  return Status::ok;
}

Status finish_signature(const Scalar& secret_key, const Scalar& e, const G1& b,
                        Signature& out) noexcept {
  Secret<Scalar> sum;
  if (const Status status = scalar_add_ct(secret_key, e, sum.get()); !is_ok(status)) {
    // Both scalars come from checked sources, so this is SK + e = 0.
    return Status::internal_error;
  }
  Secret<Scalar> inverse;
  if (const Status status = scalar_inverse_ct(sum.get(), inverse.get()); !is_ok(status)) {
    return status;
  }
  Secret<G1> a;
  if (const Status status = g1_mult_ct(b, inverse.get(), a.get()); !is_ok(status)) {
    return status;
  }
  bool is_identity = false;
  if (const Status status = g1_is_identity(a.get(), is_identity); !is_ok(status)) {
    return status;
  }
  if (is_identity) {
    return Status::internal_error;
  }
  out.e = e;
  return g1_to_affine(a.get(), out.a);
}

Status core_sign(const Ciphersuite suite, const Scalar& secret_key,
                 const std::span<const std::uint8_t> public_key,
                 const std::span<const G1Affine> generators,
                 const std::span<const std::uint8_t> header, const std::span<const Scalar> messages,
                 const std::span<const std::uint8_t> api_id, const std::span<std::uint8_t> scratch,
                 Signature& out) noexcept {
  if (generators.size() != messages.size() + 1) {
    return Status::invalid_length;
  }
  if (scratch.size() < signature_scratch_size(messages.size(), header.size())) {
    return Status::buffer_too_small;
  }
  const Status status = core_sign_steps(suite, secret_key, public_key, generators, header, messages,
                                        api_id, scratch, out);
  // The start of the scratch space held the secret key and the messages, as
  // the input of the hash for e. It is shorter than the input of
  // calculate_domain, so it fits.
  secure_wipe(std::as_writable_bytes(scratch.first((messages.size() + 2) * scalar_size)));
  return status;
}

Status check_signature_pairing(const G2Affine& w, const Signature& signature,
                               const G1& b) noexcept {
  G1 a{};
  if (const Status status = g1_from_affine(signature.a, a); !is_ok(status)) {
    return status;
  }
  Secret<G1> difference;
  if (const Status status = g1_mult_ct(a, signature.e, difference.get()); !is_ok(status)) {
    return status;
  }
  Secret<G1> minus_b;
  minus_b.get() = b;
  if (const Status status = g1_negate(minus_b.get()); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_add(difference.get(), minus_b.get(), difference.get());
      !is_ok(status)) {
    return status;
  }
  // A * e = B means the secret key is zero, which no public key encodes.
  bool is_identity = false;
  if (const Status status = g1_is_identity(difference.get(), is_identity); !is_ok(status)) {
    return status;
  }
  if (is_identity) {
    return Status::verification_failed;
  }
  Secret<G1Affine> difference_affine;
  if (const Status status = g1_to_affine(difference.get(), difference_affine.get());
      !is_ok(status)) {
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
          pairing_product_is_one(signature.a, w, difference_affine.get(), base_affine, is_one);
      !is_ok(status)) {
    return status;
  }
  return is_one ? Status::ok : Status::verification_failed;
}

Status core_verify(const Ciphersuite suite, const std::span<const std::uint8_t> public_key,
                   const G2Affine& w, const Signature& signature,
                   const std::span<const G1Affine> generators,
                   const std::span<const std::uint8_t> header,
                   const std::span<const Scalar> messages,
                   const std::span<const std::uint8_t> api_id,
                   const std::span<std::uint8_t> scratch) noexcept {
  if (generators.size() != messages.size() + 1) {
    return Status::invalid_length;
  }
  if (scratch.size() < signature_scratch_size(messages.size(), header.size())) {
    return Status::buffer_too_small;
  }
  Scalar domain{};
  if (const Status status =
          calculate_domain(suite, public_key, generators, header, api_id, scratch, domain);
      !is_ok(status)) {
    return status;
  }
  Secret<G1> b;
  if (const Status status = compute_b(suite, generators, domain, messages, b.get());
      !is_ok(status)) {
    return status;
  }
  return check_signature_pairing(w, signature, b.get());
}

Status sign(const Ciphersuite suite, const std::span<const std::uint8_t> secret_key,
            const std::span<const std::uint8_t> public_key,
            const std::span<const G1Affine> generators, const std::span<const std::uint8_t> header,
            const std::span<const std::span<const std::uint8_t>> messages,
            const std::span<Scalar> message_scalars, const std::span<std::uint8_t> scratch,
            const std::span<std::uint8_t> signature) noexcept {
  if (secret_key.size() != secret_key_size || signature.size() != signature_size) {
    return Status::invalid_length;
  }
  if (const Status status =
          check_sizes(public_key, generators, header, messages, message_scalars, scratch);
      !is_ok(status)) {
    return status;
  }
  Secret<Scalar> key;
  Status status = scalar_from_bytes(secret_key, key.get());
  if (is_ok(status)) {
    status = sign_with_key(suite, key.get(), public_key, generators, header, messages,
                           message_scalars, scratch, signature);
  }
  secure_wipe(std::as_writable_bytes(message_scalars));
  // A failure while the signature is written can leave part of it behind.
  if (!is_ok(status)) {
    secure_wipe(std::as_writable_bytes(signature));
  }
  return status;
}

Status verify(const Ciphersuite suite, const std::span<const std::uint8_t> public_key,
              const std::span<const std::uint8_t> signature,
              const std::span<const G1Affine> generators,
              const std::span<const std::uint8_t> header,
              const std::span<const std::span<const std::uint8_t>> messages,
              const std::span<Scalar> message_scalars,
              const std::span<std::uint8_t> scratch) noexcept {
  if (signature.size() != signature_size) {
    return Status::invalid_length;
  }
  if (const Status status =
          check_sizes(public_key, generators, header, messages, message_scalars, scratch);
      !is_ok(status)) {
    return status;
  }
  Signature decoded{};
  if (const Status status = octets_to_signature(signature, decoded); !is_ok(status)) {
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
  Status status = messages_to_scalars(suite, api_id.view(), messages, message_scalars);
  if (is_ok(status)) {
    status = core_verify(suite, public_key, w, decoded, generators, header, message_scalars,
                         api_id.view(), scratch);
  }
  // A holder may verify messages they never disclose. The scratch space
  // held only public values.
  secure_wipe(std::as_writable_bytes(message_scalars));
  return status;
}

}  // namespace pybbs::core
