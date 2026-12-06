// Key generation (draft section 3.4).

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "blst_adapter.hpp"
#include "ciphersuite.hpp"
#include "status.hpp"

namespace pybbs::core {

// The default key_dst: ciphersuite_id || "KEYGEN_DST_".
[[nodiscard]] Status default_key_dst(Ciphersuite suite, Dst& out) noexcept;

// Size of the scratch buffer keygen needs: the derive_input of the draft,
// key_material || I2OSP(length(key_info), 2) || key_info.
[[nodiscard]] constexpr std::size_t keygen_scratch_size(const std::size_t key_material_size,
                                                        const std::size_t key_info_size) noexcept {
  return key_material_size + 2 + key_info_size;
}

// KeyGen. key_material is 32 to 65535 octets, key_info at most 65535 and
// key_dst 1 to 255. scratch is at least keygen_scratch_size octets and is
// wiped before the function returns. secret_key is in [1, r - 1].
[[nodiscard]] Status keygen(Ciphersuite suite, std::span<const std::uint8_t> key_material,
                            std::span<const std::uint8_t> key_info,
                            std::span<const std::uint8_t> key_dst, std::span<std::uint8_t> scratch,
                            Scalar& secret_key) noexcept;

// SkToPk: W = SK * BP2, in constant time.
[[nodiscard]] Status sk_to_pk(const Scalar& secret_key, G2Affine& public_key) noexcept;

}  // namespace pybbs::core
