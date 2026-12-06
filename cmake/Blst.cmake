# Builds the vendored blst as a static library.
#
# blst ships build.sh and build.bat instead of a CMake build. This file
# mirrors them: one C translation unit (src/server.c) plus the assembly for
# the target, which is build/assembly.S everywhere except with MSVC, where
# it is the MASM or ARMASM files under build/win64.
#
# blst keeps its own warning flags. The flags of pybbs_flags do not apply.

set(BLST_DIR "${PROJECT_SOURCE_DIR}/extern/blst")

string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _pybbs_arch)
# On macOS the target can differ from the host (cibuildwheel sets
# CMAKE_OSX_ARCHITECTURES when it builds x86_64 wheels on arm64 and back).
if(APPLE AND CMAKE_OSX_ARCHITECTURES)
  string(TOLOWER "${CMAKE_OSX_ARCHITECTURES}" _pybbs_arch)
endif()
# With MSVC the compiler knows its target best: CMAKE_SYSTEM_PROCESSOR is the
# host when cross-compiling from the same machine.
if(MSVC AND CMAKE_C_COMPILER_ARCHITECTURE_ID)
  string(TOLOWER "${CMAKE_C_COMPILER_ARCHITECTURE_ID}" _pybbs_arch)
endif()

set(PYBBS_ARCH_X86_64 OFF)
set(PYBBS_ARCH_ARM64 OFF)
if(_pybbs_arch MATCHES "^(x86_64|amd64|x64)$")
  set(PYBBS_ARCH_X86_64 ON)
elseif(_pybbs_arch MATCHES "^(aarch64|arm64)$")
  set(PYBBS_ARCH_ARM64 ON)
endif()

if(MSVC)
  if(PYBBS_ARCH_ARM64)
    enable_language(ASM_MARMASM)
    file(GLOB _blst_asm CONFIGURE_DEPENDS "${BLST_DIR}/build/win64/*-armv8.asm")
  elseif(PYBBS_ARCH_X86_64)
    enable_language(ASM_MASM)
    file(GLOB _blst_asm CONFIGURE_DEPENDS "${BLST_DIR}/build/win64/*-x86_64.asm")
  else()
    message(FATAL_ERROR "blst has no MSVC assembly for '${_pybbs_arch}'")
  endif()
  add_library(blst STATIC "${BLST_DIR}/src/server.c" ${_blst_asm})
  target_compile_options(blst PRIVATE $<$<COMPILE_LANGUAGE:C>:/O2 /W4 /GS>)
  if(PYBBS_ARCH_X86_64)
    # Keep symbol case as written, as build.bat does with /Cp /Cx.
    target_compile_options(blst PRIVATE $<$<COMPILE_LANGUAGE:ASM_MASM>:/Cp /Cx>)
  endif()
else()
  enable_language(ASM)
  add_library(blst STATIC "${BLST_DIR}/src/server.c" "${BLST_DIR}/build/assembly.S")
  target_compile_options(blst PRIVATE -O2 -fno-builtin -Wall -Wextra)
endif()

if(PYBBS_ARCH_X86_64)
  # Carry both the ADX and the plain multiplication code and pick at run time.
  # Without this a wheel built on a recent CPU dies with SIGILL on an old one.
  target_compile_definitions(blst PRIVATE __BLST_PORTABLE__)
endif()

target_include_directories(blst SYSTEM PUBLIC "${BLST_DIR}/bindings")

if(PYBBS_SANITIZE)
  # Only the address sanitizer: it catches a wrong buffer size passed in by
  # our code. blst's C code is not written to be clean under UBSan.
  if(PYBBS_SANITIZE MATCHES "address")
    target_compile_options(blst PRIVATE $<$<COMPILE_LANGUAGE:C>:-fsanitize=address -fno-omit-frame-pointer>)
  endif()
endif()
