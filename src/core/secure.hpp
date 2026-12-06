// Wiping of secret data.

#pragma once

#include <cstddef>
#include <span>
#include <type_traits>

namespace pybbs::core {

// Overwrites data with zeros. The writes go through volatile references, so
// the compiler has to perform them even when the buffer is never read again.
void secure_wipe(std::span<std::byte> data) noexcept;

// Wipes any trivially copyable object, for example an array or a state
// struct.
template <typename T>
void secure_wipe_object(T& object) noexcept {
  static_assert(std::is_trivially_copyable_v<T>);
  secure_wipe(std::as_writable_bytes(std::span<T, 1>{&object, 1}));
}

// Holds a value that is secret or derived from a secret: a key, a random
// scalar, hash state that absorbed one. The value starts zeroed and is wiped
// when the holder is destroyed and when it is moved from. It cannot be
// copied.
template <typename T>
class Secret {
 public:
  Secret() noexcept = default;
  ~Secret() {
    secure_wipe_object(value_);
  }
  Secret(const Secret&) = delete;
  Secret& operator=(const Secret&) = delete;
  Secret(Secret&& other) noexcept : value_(other.value_) {
    secure_wipe_object(other.value_);
  }
  Secret& operator=(Secret&& other) noexcept {
    if (this != &other) {
      value_ = other.value_;
      secure_wipe_object(other.value_);
    }
    return *this;
  }

  [[nodiscard]] T& get() noexcept {
    return value_;
  }
  [[nodiscard]] const T& get() const noexcept {
    return value_;
  }

 private:
  T value_{};
};

}  // namespace pybbs::core
