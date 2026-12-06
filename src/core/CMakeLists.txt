add_library(pybbs_core STATIC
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
target_include_directories(pybbs_core PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(pybbs_core PUBLIC blst PRIVATE pybbs_core_flags)
