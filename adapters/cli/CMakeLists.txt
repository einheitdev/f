add_library(einheit_adapter_fw STATIC
  src/adapter.cc
  src/transport.cc
)

target_include_directories(einheit_adapter_fw PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)
# transport.cc includes the stamped f/version.h; see the same edge on
# libf-engine in the top-level CMakeLists.txt.
add_dependencies(einheit_adapter_fw f-version)

target_link_libraries(einheit_adapter_fw PUBLIC
  einheit_cli
  libf-counters
  libf-rules
  libf-sysconfig
  libf-lease
  libf-policy
  # The candidate-key contract shared with f-confd: the CLI names the
  # revision, the daemon applies it.
  libf-confd
  nlohmann_json::nlohmann_json
  cppzmq
)
