# libbbs (Fraunhofer AISEC), for differential tests.
#
# It is a second implementation of the same draft and is never shipped. The
# sources are fetched by scripts/fetch_vectors.py at the commit pinned in
# tests/vectors/manifest.json and built here against our blst, because
# libbbs's own build fetches blst's master branch.

set(LIBBBS_DIR "${PROJECT_SOURCE_DIR}/tests/vectors/external/libbbs")
if(NOT EXISTS "${LIBBBS_DIR}/src/bbs.c")
  message(FATAL_ERROR "libbbs sources are missing. Run scripts/fetch_vectors.py first.")
endif()

# The tests load it with ctypes; the differential fuzz harness links it.
if(PYBBS_BUILD_FUZZERS)
  set(PYBBS_ORACLE_TYPE STATIC)
else()
  set(PYBBS_ORACLE_TYPE SHARED)
endif()

add_library(bbs_oracle ${PYBBS_ORACLE_TYPE}
  "${LIBBBS_DIR}/src/bbs.c"
  "${LIBBBS_DIR}/src/bbs_ciphersuites.c"
  "${LIBBBS_DIR}/src/bbs_util.c"
  "${LIBBBS_DIR}/src/sha256.c"
  "${LIBBBS_DIR}/src/shake256.c"
  "${LIBBBS_DIR}/src/compat-string.c"
)
target_include_directories(bbs_oracle PUBLIC "${LIBBBS_DIR}/include")
target_link_libraries(bbs_oracle PRIVATE blst)
set_target_properties(bbs_oracle PROPERTIES
  C_STANDARD 23
  C_EXTENSIONS ON
  C_VISIBILITY_PRESET default
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/oracle"
)
