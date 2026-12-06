#include "errors.hpp"

#include <nanobind/nanobind.h>

namespace pybbs::binding {

namespace {

struct ErrorInfo {
  const char* type_name;
  const char* message;
};

[[nodiscard]] constexpr ErrorInfo info(const char* const type_name,
                                       const char* const message) noexcept {
  return ErrorInfo{.type_name = type_name, .message = message};
}

[[nodiscard]] ErrorInfo describe(const core::Status status) noexcept {
  switch (status) {
    case core::Status::ok:
      break;
    case core::Status::invalid_length:
      return info("InvalidInputError", "an input has the wrong length");
    case core::Status::limit_exceeded:
      return info("InvalidInputError", "an input is larger than pybbs accepts");
    case core::Status::invalid_scalar:
      return info("InvalidInputError", "a scalar is zero or not below the group order");
    case core::Status::invalid_point:
      return info("InvalidInputError", "a point encoding is not valid");
    case core::Status::invalid_index:
      return info("InvalidInputError", "the disclosed indexes are not valid");
    case core::Status::key_mismatch:
      return info("KeyMismatchError", "the public key does not belong to the secret key");
    case core::Status::verification_failed:
      return info("InvalidSignatureError", "the signature does not verify");
    case core::Status::randomness_failure:
      return info("RandomnessError", "the operating system did not provide random bytes");
    case core::Status::self_test_failed:
      return info("SelfTestError", "a known-answer self-test failed");
    case core::Status::buffer_too_small:
    case core::Status::internal_error:
      return info("InternalError", "internal error");
  }
  return info("InternalError", "internal error");
}

}  // namespace

void raise_for_status(const core::Status status) {
  if (status == core::Status::ok) {
    return;
  }
  const ErrorInfo error = describe(status);
  const nanobind::object type = nanobind::module_::import_("pybbs._errors").attr(error.type_name);
  PyErr_SetString(type.ptr(), error.message);
  throw nanobind::python_error();
}

}  // namespace pybbs::binding
