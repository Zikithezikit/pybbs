find_package(Python 3.11 REQUIRED
  COMPONENTS Interpreter Development.Module
  OPTIONAL_COMPONENTS Development.SABIModule)
find_package(nanobind CONFIG REQUIRED)

# STABLE_ABI gives one wheel for CPython 3.12 and newer and is ignored on
# 3.11. FREE_THREADED declares the module safe without the GIL and is ignored
# on builds that have one.
# The test-only entry points are a different source file, not a branch
# inside one, so a release build does not contain their code at all.
if(PYBBS_TEST_HOOKS)
  set(PYBBS_TEST_HOOKS_SOURCES test_hooks.cpp random_source_hooked.cpp)
else()
  set(PYBBS_TEST_HOOKS_SOURCES test_hooks_disabled.cpp random_source.cpp)
endif()

nanobind_add_module(_native
  STABLE_ABI
  FREE_THREADED
  NB_STATIC
  convert.cpp
  errors.cpp
  generator_cache.cpp
  keys.cpp
  module.cpp
  os_random.cpp
  proof.cpp
  signature.cpp
  ${PYBBS_TEST_HOOKS_SOURCES}
)
if(WIN32)
  # BCryptGenRandom. The definitions keep windows.h small and stop it from
  # defining min and max as macros.
  target_link_libraries(_native PRIVATE bcrypt)
  target_compile_definitions(_native PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
endif()
target_link_libraries(_native PRIVATE pybbs_core pybbs_flags)

# nanobind's headers are not written for our warning set, so they are
# included as system headers. NB_DIR is set by nanobind's CMake package.
target_include_directories(_native SYSTEM PRIVATE "${NB_DIR}/include")

# blst's assembly marks some of its symbols global. Keep every symbol of the
# static libraries out of the module's export table, so that loading pybbs
# next to another copy of blst cannot mix the two.
include(CheckLinkerFlag)
check_linker_flag(CXX "-Wl,--exclude-libs,ALL" PYBBS_LINKS_EXCLUDE_LIBS)
if(PYBBS_LINKS_EXCLUDE_LIBS)
  target_link_options(_native PRIVATE "-Wl,--exclude-libs,ALL")
endif()

install(TARGETS _native LIBRARY DESTINATION pybbs)
