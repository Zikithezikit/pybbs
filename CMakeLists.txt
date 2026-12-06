cmake_minimum_required(VERSION 3.26...4.2)

project(pybbs LANGUAGES C CXX)

# scikit-build-core sets SKBUILD when it drives the build for a wheel. A plain
# CMake build is for development: C++ unit tests, analyzers and fuzzers.
if(DEFINED SKBUILD)
  set(PYBBS_IS_WHEEL_BUILD ON)
else()
  set(PYBBS_IS_WHEEL_BUILD OFF)
endif()

option(PYBBS_BUILD_PYTHON "Build the pybbs._native extension module" ${PYBBS_IS_WHEEL_BUILD})
option(PYBBS_BUILD_TESTS "Build the C++ unit tests" OFF)
option(PYBBS_BUILD_FUZZERS "Build the libFuzzer harnesses (needs clang)" OFF)
option(PYBBS_BUILD_CTIME "Build the valgrind constant-time test (needs valgrind/memcheck.h)" OFF)
option(PYBBS_BUILD_ORACLE "Build libbbs as a shared library for differential tests" OFF)
option(PYBBS_TEST_HOOKS "Compile test-only entry points. Never enable this for a release build" OFF)
option(PYBBS_WERROR "Treat compiler warnings in pybbs code as errors" ON)
option(PYBBS_COVERAGE "Instrument pybbs code for coverage" OFF)
set(PYBBS_SANITIZE "" CACHE STRING "Sanitizers for pybbs and blst, for example address,undefined")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
# No C++ modules here; skip the dependency scan CMake adds for C++20.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

include(cmake/CompilerFlags.cmake)
include(cmake/Blst.cmake)

add_subdirectory(src/core)

if(PYBBS_BUILD_PYTHON)
  add_subdirectory(src/bindings)
endif()

if(PYBBS_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests/cpp)
endif()

if(PYBBS_BUILD_ORACLE)
  add_subdirectory(tests/oracle)
endif()

if(PYBBS_BUILD_FUZZERS)
  add_subdirectory(fuzz)
endif()

if(PYBBS_BUILD_CTIME)
  add_subdirectory(tests/ctime)
endif()
