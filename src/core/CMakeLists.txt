# Every source of the core but declassify.cpp. pybbs_core adds the shipped
# declassify; the constant-time and fault tests link their own versions of it
# (declassify.hpp explains why).
add_library(pybbs_core_objects OBJECT
  blst_adapter.cpp
  ciphersuite.cpp
  codec.cpp
  generators.cpp
  hash.cpp
  keccak.cpp
  keys.cpp
  proof.cpp
  secure.cpp
  selftest.cpp
  serialize.cpp
  signature.cpp
)
target_include_directories(pybbs_core_objects PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(pybbs_core_objects PUBLIC blst PRIVATE pybbs_core_flags)

# pybbs_core_with(<name> <declassify source>...) makes a static core library
# with the given declassify.
function(pybbs_core_with name)
  add_library(${name} STATIC $<TARGET_OBJECTS:pybbs_core_objects> ${ARGN})
  target_include_directories(${name} PUBLIC "${PROJECT_SOURCE_DIR}/src")
  target_link_libraries(${name} PUBLIC blst PRIVATE pybbs_core_flags)
endfunction()

pybbs_core_with(pybbs_core declassify.cpp)
