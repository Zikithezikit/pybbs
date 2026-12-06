#include "generators.hpp"

#include <string_view>

#include "hash.hpp"

namespace pybbs::core {

namespace {

constexpr std::string_view seed_dst_suffix = "SIG_GENERATOR_SEED_";
constexpr std::string_view generator_dst_suffix = "SIG_GENERATOR_DST_";
constexpr std::string_view message_seed_suffix = "MESSAGE_GENERATOR_SEED";
// P1 comes from the same procedure with this seed (draft section 7.2).
constexpr std::string_view p1_seed_suffix = "BP_MESSAGE_GENERATOR_SEED";

constexpr std::size_t index_size = 8;

// P1 of each ciphersuite, as printed in draft sections 7.2.1 and 7.2.2.
constexpr std::array<std::uint8_t, g1_point_size> p1_sha_256{
    0xa8, 0xce, 0x25, 0x61, 0x02, 0x84, 0x08, 0x21, 0xa3, 0xe9, 0x4e, 0xa9, 0x02, 0x5e, 0x46, 0x62,
    0xb2, 0x05, 0x76, 0x2f, 0x97, 0x76, 0xb3, 0xa7, 0x66, 0xc8, 0x72, 0xb9, 0x48, 0xf1, 0xfd, 0x22,
    0x5e, 0x7c, 0x59, 0x69, 0x85, 0x88, 0xe7, 0x0d, 0x11, 0x40, 0x6d, 0x16, 0x1b, 0x4e, 0x28, 0xc9,
};
constexpr std::array<std::uint8_t, g1_point_size> p1_shake_256{
    0x89, 0x29, 0xdf, 0xbc, 0x7e, 0x66, 0x42, 0xc4, 0xed, 0x9c, 0xba, 0x08, 0x56, 0xe4, 0x93, 0xf8,
    0xb9, 0xd7, 0xd5, 0xfc, 0xb0, 0xc3, 0x1e, 0xf8, 0xfd, 0xcd, 0x34, 0xd5, 0x06, 0x48, 0xa5, 0x6c,
    0x79, 0x5e, 0x10, 0x6e, 0x9e, 0xad, 0xa6, 0xe0, 0xbd, 0xa3, 0x86, 0xb4, 0x14, 0x15, 0x07, 0x55,
};

struct GeneratorDsts {
  Dst seed;
  Dst generator;
};

[[nodiscard]] Status make_generator_dsts(const std::span<const std::uint8_t> api_id,
                                         GeneratorDsts& out) noexcept {
  if (const Status status = make_dst(api_id, seed_dst_suffix, out.seed); !is_ok(status)) {
    return status;
  }
  return make_dst(api_id, generator_dst_suffix, out.generator);
}

// One round of the loop of create_generators:
//   v = expand_message(v || I2OSP(i, 8), seed_dst, expand_len)
//   generator_i = hash_to_curve_g1(v, generator_dst)
[[nodiscard]] Status next_generator(const Ciphersuite suite, const GeneratorDsts& dsts,
                                    GeneratorState& state, G1Affine& out) noexcept {
  if (state.count >= max_generators) {
    return Status::limit_exceeded;
  }
  std::array<std::uint8_t, expand_len + index_size> input{};
  const std::uint64_t index = std::uint64_t{state.count} + 1;
  for (std::size_t i = 0; i < expand_len; ++i) {
    input.at(i) = state.v.at(i);
  }
  for (std::size_t i = 0; i < index_size; ++i) {
    const auto shift = static_cast<unsigned>(8 * (index_size - 1 - i));
    input.at(expand_len + i) = static_cast<std::uint8_t>(index >> shift);
  }
  if (const Status status = expand_message(suite, input, dsts.seed.view(), state.v);
      !is_ok(status)) {
    return status;
  }
  G1 point{};
  if (const Status status = hash_to_curve_g1(suite, state.v, dsts.generator.view(), point);
      !is_ok(status)) {
    return status;
  }
  ++state.count;
  return g1_to_affine(point, out);
}

// create_generators with a chosen generator_seed suffix.
[[nodiscard]] Status generate(const Ciphersuite suite, const std::span<const std::uint8_t> api_id,
                              const std::string_view seed_suffix, GeneratorState& state,
                              const std::span<G1Affine> out) noexcept {
  if (state.count > max_generators || out.size() > max_generators - state.count) {
    return Status::limit_exceeded;
  }
  GeneratorDsts dsts{};
  if (const Status status = make_generator_dsts(api_id, dsts); !is_ok(status)) {
    return status;
  }
  if (state.count == 0) {
    Dst generator_seed{};
    if (const Status status = make_dst(api_id, seed_suffix, generator_seed); !is_ok(status)) {
      return status;
    }
    if (const Status status =
            expand_message(suite, generator_seed.view(), dsts.seed.view(), state.v);
        !is_ok(status)) {
      return status;
    }
  }
  for (G1Affine& generator : out) {
    if (const Status status = next_generator(suite, dsts, state, generator); !is_ok(status)) {
      return status;
    }
  }
  return Status::ok;
}

}  // namespace

Status create_generators(const Ciphersuite suite, const std::span<const std::uint8_t> api_id,
                         GeneratorState& state, const std::span<G1Affine> out) noexcept {
  return generate(suite, api_id, message_seed_suffix, state, out);
}

Status fixed_point_p1(const Ciphersuite suite, G1Affine& out) noexcept {
  switch (suite) {
    case Ciphersuite::bls12_381_sha_256:
      return g1_from_bytes(p1_sha_256, out);
    case Ciphersuite::bls12_381_shake_256:
      return g1_from_bytes(p1_shake_256, out);
  }
  return Status::internal_error;
}

Status compute_p1(const Ciphersuite suite, G1Affine& out) noexcept {
  Dst api_id{};
  if (const Status status = make_api_id(suite, api_id); !is_ok(status)) {
    return status;
  }
  GeneratorState state{};
  return generate(suite, api_id.view(), p1_seed_suffix, state, std::span<G1Affine, 1>{&out, 1});
}

}  // namespace pybbs::core
