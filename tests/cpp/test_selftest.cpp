#include <doctest/doctest.h>

#include "core/selftest.hpp"

using pybbs::core::Status;

TEST_CASE("the self-test passes on a correct build") {
  CHECK(pybbs::core::run_self_test() == Status::ok);
}
