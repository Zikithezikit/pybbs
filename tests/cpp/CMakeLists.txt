# doctest is a single header. It is fetched once and pinned by its SHA-256.
set(DOCTEST_VERSION "2.5.3")
set(DOCTEST_SHA256 "cfd518a3ef90f67e1f3ba514df23fb3627437de1a2feeba78cf5062a40021421")
set(DOCTEST_DIR "${CMAKE_BINARY_DIR}/_deps/doctest-${DOCTEST_VERSION}")
if(NOT EXISTS "${DOCTEST_DIR}/doctest/doctest.h")
  file(DOWNLOAD
    "https://raw.githubusercontent.com/doctest/doctest/v${DOCTEST_VERSION}/doctest/doctest.h"
    "${DOCTEST_DIR}/doctest/doctest.h"
    EXPECTED_HASH SHA256=${DOCTEST_SHA256}
    TLS_VERIFY ON
  )
endif()

add_executable(core_tests
  main.cpp
  test_blst_adapter.cpp
  test_codec.cpp
  test_hash.cpp
  test_keccak.cpp
  test_proof.cpp
  test_selftest.cpp
  test_signature.cpp
)
target_include_directories(core_tests SYSTEM PRIVATE "${DOCTEST_DIR}")
target_link_libraries(core_tests PRIVATE pybbs_core pybbs_flags)
add_test(NAME core_tests COMMAND core_tests)

# The fault tests run against a core whose declassify can make any one check
# fail (declassify_faults.cpp).
pybbs_core_with(pybbs_core_faults declassify_faults.cpp)
add_executable(core_fault_tests main.cpp test_faults.cpp)
target_include_directories(core_fault_tests SYSTEM PRIVATE "${DOCTEST_DIR}")
target_link_libraries(core_fault_tests PRIVATE pybbs_core_faults pybbs_flags)
add_test(NAME core_fault_tests COMMAND core_fault_tests)
