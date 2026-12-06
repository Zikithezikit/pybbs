#include "selftest.hpp"

#include <array>
#include <cstdint>

#include "blst_adapter.hpp"

namespace pybbs::core {

namespace {

// An arbitrary scalar for the pairing test: the bytes 0x01 .. 0x20.
constexpr std::array<std::uint8_t, scalar_size> pairing_test_scalar{
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
};

struct PairingInputs {
  G1Affine scaled_g1;   // a * BP1
  G1Affine negated_g1;  // -BP1
  G2Affine base_g2;     // BP2
  G2Affine scaled_g2;   // a * BP2
};

[[nodiscard]] Status make_pairing_inputs(PairingInputs& out) noexcept {
  Scalar scalar{};
  if (const Status status = scalar_from_bytes(pairing_test_scalar, scalar); !is_ok(status)) {
    return status;
  }
  G1 base_g1{};
  G2 base_g2{};
  if (const Status status = g1_generator(base_g1); !is_ok(status)) {
    return status;
  }
  if (const Status status = g2_generator(base_g2); !is_ok(status)) {
    return status;
  }
  G1 scaled_g1{};
  G2 scaled_g2{};
  if (const Status status = g1_mult_ct(base_g1, scalar, scaled_g1); !is_ok(status)) {
    return status;
  }
  if (const Status status = g2_mult_ct(base_g2, scalar, scaled_g2); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_negate(base_g1); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_to_affine(scaled_g1, out.scaled_g1); !is_ok(status)) {
    return status;
  }
  if (const Status status = g1_to_affine(base_g1, out.negated_g1); !is_ok(status)) {
    return status;
  }
  if (const Status status = g2_to_affine(base_g2, out.base_g2); !is_ok(status)) {
    return status;
  }
  return g2_to_affine(scaled_g2, out.scaled_g2);
}

// Bilinearity: e(a * BP1, BP2) = e(BP1, a * BP2). The second check makes sure
// the comparison can fail: e(a * BP1, BP2) != e(BP1, BP2) for a != 1.
[[nodiscard]] Status self_test_pairing() noexcept {
  PairingInputs inputs{};
  if (const Status status = make_pairing_inputs(inputs); !is_ok(status)) {
    return status;
  }
  bool is_one = false;
  if (const Status status = pairing_product_is_one(inputs.scaled_g1, inputs.base_g2,
                                                   inputs.negated_g1, inputs.scaled_g2, is_one);
      !is_ok(status)) {
    return status;
  }
  if (!is_one) {
    return Status::self_test_failed;
  }
  if (const Status status = pairing_product_is_one(inputs.scaled_g1, inputs.base_g2,
                                                   inputs.negated_g1, inputs.base_g2, is_one);
      !is_ok(status)) {
    return status;
  }
  if (is_one) {
    return Status::self_test_failed;
  }
  return Status::ok;
}

}  // namespace

Status run_self_test() noexcept {
  return self_test_pairing();
}

}  // namespace pybbs::core
