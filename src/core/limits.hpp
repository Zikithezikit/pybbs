// Size limits and fixed sizes.
//
// Every loop in the core is bounded by one of these constants, and every
// input is checked against them before any loop, hash or group operation.
// The draft allows up to 2^64 - 1 messages and octets. The limits here are
// far above what a credential needs and keep all size arithmetic in range.

#pragma once

#include <cstddef>
#include <cstdint>

namespace pybbs::core {

// Encoded sizes, draft section 7.2 (octet_scalar_length, octet_point_length).
inline constexpr std::size_t scalar_size = 32;
inline constexpr std::size_t g1_point_size = 48;
inline constexpr std::size_t g2_point_size = 96;

inline constexpr std::size_t secret_key_size = scalar_size;
inline constexpr std::size_t public_key_size = g2_point_size;
inline constexpr std::size_t signature_size = g1_point_size + scalar_size;
// A proof is three points and four scalars, plus one scalar for each
// undisclosed message.
inline constexpr std::size_t proof_size_floor = (3 * g1_point_size) + (4 * scalar_size);

// expand_len of both ciphersuites: ceil((ceil(log2(r)) + k) / 8).
inline constexpr std::size_t expand_len = 48;

// Largest number of messages in one signature. A generator cache of this
// size takes about 6 MiB per ciphersuite and the largest proof is about
// 2 MiB.
inline constexpr std::size_t max_messages = 65'535;

// Largest length of one message, of the header and of the presentation
// header.
inline constexpr std::size_t max_message_size = std::size_t{16} * 1024 * 1024;
inline constexpr std::size_t max_header_size = max_message_size;
inline constexpr std::size_t max_presentation_header_size = max_message_size;

// Largest sum of the message lengths of one call. The binding copies the
// messages into one buffer, so the copy needs a bound of its own.
inline constexpr std::size_t max_total_message_size = std::size_t{256} * 1024 * 1024;

// KeyGen: key_material is at least 32 octets (draft section 3.4.1). The
// draft sets no maximum; a bounded loop needs one.
inline constexpr std::size_t min_key_material_size = 32;
inline constexpr std::size_t max_key_material_size = 65'535;
inline constexpr std::size_t max_key_info_size = 65'535;

// RFC 9380 section 5.3: a domain separation tag is at most 255 octets.
inline constexpr std::size_t max_dst_size = 255;
// RFC 9380 section 5.3.2: expand_message_xof returns at most 65535 octets.
inline constexpr std::size_t xof_max_output_size = 65'535;
// RFC 9380 section 5.3.1: expand_message_xmd returns at most 255 hash
// outputs, which is 255 * 32 octets for SHA-256.
inline constexpr std::size_t xmd_max_output_size = std::size_t{255} * 32;

// Largest proof this library reads or writes.
inline constexpr std::size_t max_proof_size = proof_size_floor + (max_messages * scalar_size);

// Largest input of one hash call. The longest one is the input of
// calculate_domain: the public key, the count, Q_1 and one generator per
// message, the api_id, and the length-prefixed header.
inline constexpr std::size_t length_prefix_size = 8;
inline constexpr std::size_t max_hash_input_size =
    public_key_size + length_prefix_size + ((max_messages + 1) * g1_point_size) + max_dst_size +
    length_prefix_size + max_header_size;
static_assert(max_hash_input_size >= max_message_size);

}  // namespace pybbs::core
