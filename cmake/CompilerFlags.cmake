# pybbs_flags carries the warning set, the hardening flags and the optional
# instrumentation for code written in this repository. Vendored code does not
# link it.

include(CheckCXXCompilerFlag)
include(CheckLinkerFlag)

add_library(pybbs_flags INTERFACE)

# The probes run with -Werror: Clang only warns about a flag it ignores on the
# target, and that warning would then fail the real build.
function(pybbs_add_compile_flag_if_supported flag)
  string(MAKE_C_IDENTIFIER "PYBBS_HAS${flag}" _var)
  set(CMAKE_REQUIRED_FLAGS "-Werror")
  check_cxx_compiler_flag("${flag}" ${_var})
  if(${_var})
    target_compile_options(pybbs_flags INTERFACE "${flag}")
  endif()
endfunction()

function(pybbs_add_link_flag_if_supported flag)
  string(MAKE_C_IDENTIFIER "PYBBS_LINKS${flag}" _var)
  set(CMAKE_REQUIRED_FLAGS "-Werror")
  check_linker_flag(CXX "${flag}" ${_var})
  if(${_var})
    target_link_options(pybbs_flags INTERFACE "${flag}")
  endif()
endfunction()

if(MSVC)
  target_compile_options(pybbs_flags INTERFACE /W4 /permissive- /utf-8 /GS /guard:cf /sdl)
  target_link_options(pybbs_flags INTERFACE /guard:cf /DYNAMICBASE /NXCOMPAT)
  if(PYBBS_WERROR)
    target_compile_options(pybbs_flags INTERFACE /WX)
  endif()
else()
  target_compile_options(pybbs_flags INTERFACE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wsign-conversion
    -Wshadow
    -Wold-style-cast
    -Wcast-qual
    -Wformat=2
    -Wnull-dereference
    -Wimplicit-fallthrough
    -Wundef
  )
  if(PYBBS_WERROR)
    target_compile_options(pybbs_flags INTERFACE -Werror)
  endif()

  # Hardening. _FORTIFY_SOURCE needs optimization, so it is left out of
  # unoptimized and sanitizer builds, where it only produces a warning.
  if(NOT PYBBS_SANITIZE)
    target_compile_options(pybbs_flags INTERFACE
      $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>
      $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>
    )
  endif()
  target_compile_options(pybbs_flags INTERFACE -fstack-protector-strong)
  pybbs_add_compile_flag_if_supported(-fstack-clash-protection)
  pybbs_add_compile_flag_if_supported(-fcf-protection=full)
  # Apple's arm64 ABI does not use these return-address signatures, and its
  # unwinder cannot step through a frame that has them: the first C++
  # exception would end the process. Pointer authentication on macOS is the
  # separate arm64e ABI.
  if(NOT APPLE)
    pybbs_add_compile_flag_if_supported(-mbranch-protection=standard)
  endif()
  pybbs_add_link_flag_if_supported(-Wl,-z,relro,-z,now)
  pybbs_add_link_flag_if_supported(-Wl,-z,noexecstack)
endif()

if(PYBBS_SANITIZE)
  if(MSVC)
    message(FATAL_ERROR "PYBBS_SANITIZE is only supported with GCC and Clang")
  endif()
  target_compile_options(pybbs_flags INTERFACE
    -fsanitize=${PYBBS_SANITIZE} -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(pybbs_flags INTERFACE -fsanitize=${PYBBS_SANITIZE})
endif()

if(PYBBS_COVERAGE)
  if(MSVC)
    message(FATAL_ERROR "PYBBS_COVERAGE is only supported with GCC and Clang")
  endif()
  # The counters are updated atomically because the tests call the core
  # from many threads at once.
  target_compile_options(pybbs_flags INTERFACE --coverage -fprofile-update=atomic -O0 -g)
  target_link_options(pybbs_flags INTERFACE --coverage)
endif()

# The core is built without exceptions and RTTI. The binding needs both for
# nanobind and links pybbs_flags only.
add_library(pybbs_core_flags INTERFACE)
target_link_libraries(pybbs_core_flags INTERFACE pybbs_flags)
if(MSVC)
  target_compile_options(pybbs_core_flags INTERFACE /EHs-c- /GR-)
  target_compile_definitions(pybbs_core_flags INTERFACE _HAS_EXCEPTIONS=0)
else()
  target_compile_options(pybbs_core_flags INTERFACE -fno-exceptions -fno-rtti)
endif()
