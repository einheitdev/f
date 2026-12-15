# f-l7's libFuzzer targets, under ASan and UBSan (F_FUZZ=ON, clang).
#
# The library's sources are compiled again here with the sanitizers and
# coverage, so nothing else in the tree is instrumented. Run a target
# with its seed corpus (tests/fuzz/README.md):
#   build-fuzz/tests/fuzz/fuzz_l7_tls -max_total_time=600 \
#     <scratch corpus dir> tests/fuzz/corpus/tls
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "F_FUZZ needs clang (libFuzzer)")
endif()

set(F_FUZZ_FLAGS
  -fsanitize=address,undefined
  -fno-sanitize-recover=undefined
  -fno-omit-frame-pointer
  -g -O1)

list(TRANSFORM F_L7_SOURCES PREPEND "${PROJECT_SOURCE_DIR}/"
     OUTPUT_VARIABLE l7_fuzz_sources)
add_library(l7-fuzz-core STATIC ${l7_fuzz_sources})
target_include_directories(l7-fuzz-core PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(l7-fuzz-core PUBLIC nlohmann_json::nlohmann_json
  OpenSSL::Crypto)
target_compile_options(l7-fuzz-core PRIVATE ${F_FUZZ_FLAGS}
  -fsanitize=fuzzer-no-link)

foreach(target tls http reassembly packets ruleset quic table_delta)
  add_executable(fuzz_l7_${target} fuzz_l7_${target}.cc)
  target_include_directories(fuzz_l7_${target} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/tests)
  target_link_libraries(fuzz_l7_${target} PRIVATE l7-fuzz-core)
  target_compile_options(fuzz_l7_${target} PRIVATE ${F_FUZZ_FLAGS}
    -fsanitize=fuzzer)
  target_link_options(fuzz_l7_${target} PRIVATE
    -fsanitize=fuzzer,address,undefined)
endforeach()
