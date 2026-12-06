# libFuzzer harnesses for the parsers, the hash layer, Verify and ProofVerify,
# and a differential harness against libbbs. scripts/fuzz.sh
# configures this with clang, AddressSanitizer and UBSan and runs them.
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "PYBBS_BUILD_FUZZERS needs clang: libFuzzer is part of it")
endif()

# Coverage feedback has to come from the code under test, not only from the
# harness.
target_compile_options(pybbs_core_objects PRIVATE -fsanitize=fuzzer-no-link)
target_compile_options(pybbs_core PRIVATE -fsanitize=fuzzer-no-link)
target_compile_options(blst PRIVATE -fsanitize=fuzzer-no-link)

function(pybbs_add_fuzzer name)
  add_executable(${name} ${name}.cpp)
  target_link_libraries(${name} PRIVATE pybbs_core pybbs_flags)
  target_compile_options(${name} PRIVATE -fsanitize=fuzzer)
  target_link_options(${name} PRIVATE -fsanitize=fuzzer)
endfunction()

pybbs_add_fuzzer(fuzz_octets_to_pubkey)
pybbs_add_fuzzer(fuzz_octets_to_signature)
pybbs_add_fuzzer(fuzz_octets_to_proof)
pybbs_add_fuzzer(fuzz_expand_message)
pybbs_add_fuzzer(fuzz_verify)
pybbs_add_fuzzer(fuzz_proof_verify)

if(NOT TARGET bbs_oracle)
  message(FATAL_ERROR "fuzz_differential needs libbbs: configure with PYBBS_BUILD_ORACLE=ON")
endif()
pybbs_add_fuzzer(fuzz_differential)
target_link_libraries(fuzz_differential PRIVATE bbs_oracle)
