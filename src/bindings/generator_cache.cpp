#include "generator_cache.hpp"

#include <array>
#include <mutex>
#include <span>
#include <utility>

#include "core/generators.hpp"

namespace pybbs::binding {

namespace {

struct Cache {
  std::mutex mutex;
  Generators list = std::make_shared<const std::vector<core::G1Affine>>();
  // Where create_generators stopped, so that a longer list continues from
  // there.
  core::GeneratorState state;
};

// One cache per ciphersuite. The object is never destroyed: a thread that
// still runs when the process exits may hold the lock, and a static
// destructor would pull the cache from under it.
[[nodiscard]] Cache& cache_of(const core::Ciphersuite suite) {
  // NOLINTNEXTLINE(cppcoreguidelines-owning-memory): deliberately never freed, see above.
  static auto* const caches = new std::array<Cache, 2>{};
  return suite == core::Ciphersuite::bls12_381_sha_256 ? caches->front() : caches->back();
}

// The list of the cache extended to count generators.
[[nodiscard]] core::Status extend(const core::Ciphersuite suite, Cache& cache,
                                  const std::size_t count) {
  core::Dst api_id{};
  if (const core::Status status = core::make_api_id(suite, api_id); !core::is_ok(status)) {
    return status;
  }
  const std::size_t known = cache.list->size();
  auto longer = std::make_shared<std::vector<core::G1Affine>>();
  longer->reserve(count);
  longer->assign(cache.list->begin(), cache.list->end());
  longer->resize(count);
  // The cache changes only if every new generator was computed.
  core::GeneratorState state = cache.state;
  if (const core::Status status = core::create_generators(
          suite, api_id.view(), state, std::span<core::G1Affine>{*longer}.subspan(known));
      !core::is_ok(status)) {
    return status;
  }
  cache.state = state;
  cache.list = std::move(longer);
  return core::Status::ok;
}

}  // namespace

core::Status cached_generators(const core::Ciphersuite suite, const std::size_t count,
                               Generators& out) {
  if (count > core::max_generators) {
    return core::Status::limit_exceeded;
  }
  Cache& cache = cache_of(suite);
  const std::scoped_lock lock{cache.mutex};
  if (cache.list->size() < count) {
    if (const core::Status status = extend(suite, cache, count); !core::is_ok(status)) {
      return status;
    }
  }
  out = cache.list;
  return core::Status::ok;
}

}  // namespace pybbs::binding
