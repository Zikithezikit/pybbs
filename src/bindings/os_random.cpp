#include "os_random.hpp"

#include <algorithm>
#include <cstddef>

#include "core/limits.hpp"

#ifdef _WIN32
// windows.h has to come before bcrypt.h.
#include <windows.h>

#include <bcrypt.h>
#elif defined(__linux__)
#include <cerrno>

#include <sys/random.h>
#else
#include <sys/random.h>
#include <unistd.h>
#endif

namespace pybbs::binding {

namespace {

// getentropy returns at most 256 octets, and getrandom never returns fewer
// than it was asked for up to that size. One request size serves all three
// systems.
constexpr std::size_t chunk_size = 256;

// The largest request: 48 octets for each random scalar of the largest
// proof.
constexpr std::size_t max_request_size = (core::max_messages + 5) * core::expand_len;

#ifdef __linux__
// How often a call interrupted by a signal is repeated.
constexpr int max_interrupts = 64;
#endif

[[nodiscard]] bool fill_chunk(const std::span<std::uint8_t> chunk) noexcept {
#ifdef _WIN32
  const NTSTATUS status = BCryptGenRandom(nullptr, chunk.data(), static_cast<ULONG>(chunk.size()),
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  return status >= 0;
#elif defined(__linux__)
  for (int attempt = 0; attempt < max_interrupts; ++attempt) {
    const ssize_t count = getrandom(chunk.data(), chunk.size(), 0);
    if (count >= 0) {
      return static_cast<std::size_t>(count) == chunk.size();
    }
    if (errno != EINTR) {
      return false;
    }
  }
  return false;
#else
  return getentropy(chunk.data(), chunk.size()) == 0;
#endif
}

}  // namespace

core::Status os_random(const std::span<std::uint8_t> out) noexcept {
  if (out.size() > max_request_size) {
    return core::Status::limit_exceeded;
  }
  for (std::size_t offset = 0; offset < out.size(); offset += chunk_size) {
    const std::size_t size = std::min(chunk_size, out.size() - offset);
    if (!fill_chunk(out.subspan(offset, size))) {
      // Do not leave a partly random buffer behind.
      std::ranges::fill(out, std::uint8_t{0});
      return core::Status::randomness_failure;
    }
  }
  return core::Status::ok;
}

}  // namespace pybbs::binding
