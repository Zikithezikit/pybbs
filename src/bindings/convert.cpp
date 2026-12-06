#include "convert.hpp"

#include <algorithm>
#include <iterator>

#include "core/limits.hpp"
#include "core/secure.hpp"
#include "core/status.hpp"
#include "errors.hpp"

namespace pybbs::binding {

namespace {

// Holds an exported buffer and releases it on every path. While it is held,
// a bytearray cannot be resized by another thread.
class BufferView {
 public:
  explicit BufferView(const nanobind::handle value) {
    if (PyObject_GetBuffer(value.ptr(), &buffer_, PyBUF_SIMPLE) != 0) {
      throw nanobind::python_error();
    }
  }
  ~BufferView() {
    PyBuffer_Release(&buffer_);
  }
  BufferView(const BufferView&) = delete;
  BufferView& operator=(const BufferView&) = delete;
  BufferView(BufferView&&) = delete;
  BufferView& operator=(BufferView&&) = delete;

  [[nodiscard]] std::span<const std::uint8_t> span() const noexcept {
    if (buffer_.buf == nullptr || buffer_.len <= 0) {
      return {};
    }
    return {static_cast<const std::uint8_t*>(buffer_.buf), static_cast<std::size_t>(buffer_.len)};
  }

 private:
  Py_buffer buffer_{};
};

}  // namespace

std::span<const std::uint8_t> view(const nanobind::bytes& data) {
  const void* const octets = data.data();
  if (octets == nullptr) {
    throw nanobind::python_error();
  }
  return std::span<const std::uint8_t>{static_cast<const std::uint8_t*>(octets), data.size()};
}

nanobind::bytes to_bytes(const std::span<const std::uint8_t> data) {
  return nanobind::bytes{data.data(), data.size()};
}

std::vector<std::span<const std::uint8_t>> views_of(const std::vector<nanobind::bytes>& messages) {
  std::vector<std::span<const std::uint8_t>> views;
  views.reserve(messages.size());
  std::ranges::transform(messages, std::back_inserter(views),
                         [](const nanobind::bytes& message) { return view(message); });
  return views;
}

bool read_indexes(const nanobind::list& list, std::vector<std::size_t>& out) {
  if (list.size() > core::max_messages) {
    return false;
  }
  out.reserve(list.size());
  for (const nanobind::handle item : list) {
    if (PyLong_Check(item.ptr()) == 0 || PyBool_Check(item.ptr()) != 0) {
      throw nanobind::type_error("each disclosed index must be an int");
    }
    int overflow = 0;
    const long long value = PyLong_AsLongLongAndOverflow(item.ptr(), &overflow);
    if (value == -1 && PyErr_Occurred() != nullptr) {
      throw nanobind::python_error();
    }
    if (overflow != 0 || value < 0) {
      return false;
    }
    out.push_back(static_cast<std::size_t>(value));
  }
  return true;
}

core::Ciphersuite ciphersuite_from_int(const int value) {
  switch (value) {
    case static_cast<int>(core::Ciphersuite::bls12_381_sha_256):
      return core::Ciphersuite::bls12_381_sha_256;
    case static_cast<int>(core::Ciphersuite::bls12_381_shake_256):
      return core::Ciphersuite::bls12_381_shake_256;
    default:
      throw nanobind::value_error("unknown ciphersuite");
  }
}

SecretOctets copy_secret(const nanobind::handle value, const std::size_t max_size) {
  if (!nanobind::isinstance<nanobind::bytes>(value) &&
      !nanobind::isinstance<nanobind::bytearray>(value)) {
    throw nanobind::type_error("a secret input must be bytes or bytearray");
  }
  const BufferView buffer{value};
  const std::span<const std::uint8_t> octets = buffer.span();
  if (octets.size() > max_size) {
    raise_for_status(core::Status::limit_exceeded);
  }
  SecretOctets copy{octets.size()};
  std::ranges::copy(octets, copy.span().begin());
  return copy;
}

}  // namespace pybbs::binding
