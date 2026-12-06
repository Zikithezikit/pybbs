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

set(LIBBBS_SOURCES
  "${LIBBBS_DIR}/src/bbs.c"
  "${LIBBBS_DIR}/src/bbs_ciphersuites.c"
  "${LIBBBS_DIR}/src/bbs_util.c"
  "${LIBBBS_DIR}/src/sha256.c"
  "${LIBBBS_DIR}/src/shake256.c"
  "${LIBBBS_DIR}/src/compat-string.c"
)

# The tests load the shared library with ctypes. The differential fuzz
# harness links the static one.
add_library(bbs_oracle SHARED ${LIBBBS_SOURCES})
set_target_properties(bbs_oracle PROPERTIES
  C_VISIBILITY_PRESET default
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/oracle"
)
set(LIBBBS_TARGETS bbs_oracle)
if(PYBBS_BUILD_FUZZERS)
  add_library(bbs_oracle_static STATIC ${LIBBBS_SOURCES})
  list(APPEND LIBBBS_TARGETS bbs_oracle_static)
endif()

foreach(target IN LISTS LIBBBS_TARGETS)
  target_include_directories(${target} PUBLIC "${LIBBBS_DIR}/include")
  target_link_libraries(${target} PRIVATE blst)
  set_target_properties(${target} PROPERTIES C_STANDARD 23 C_EXTENSIONS ON)
endforeach()
