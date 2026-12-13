# The judgement the pages make about fd's answers, with no Crow and no
# libbpf behind it, so every decision is reachable from a unit test.
# The inside of a route handler is not: the removed `/counters` page
# was wrong on every box ever deployed and no test could see it,
# because there was nothing to call.
add_library(einheit_ui_adapter_fw_views STATIC
  src/views.cc
  src/history.cc
  src/history_store.cc
  src/logs_page.cc
  src/rotating_log.cc
  src/fwl_highlight.cc
  src/console.cc
  src/policy_change.cc
  src/system_change.cc
  src/interfaces_view.cc
  src/prefs.cc
  src/dhcp_page.cc
  src/names_page.cc
  src/lease_watch.cc
  src/leases_page.cc
  src/conntrack_page.cc
  src/services_page.cc
  src/diagnostics.cc
  src/updates_page.cc
  src/backup_page.cc
  src/config_history_page.cc
  src/tool_runs.cc
  src/tool_plans.cc
  src/tool_parsers.cc
  src/terminal_sessions.cc
  src/ssh_page.cc
  src/account_page.cc
  src/changes_view.cc
  src/changes_area.cc
)

target_include_directories(einheit_ui_adapter_fw_views PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

find_package(ZLIB REQUIRED)
target_link_libraries(einheit_ui_adapter_fw_views PUBLIC
  ZLIB::ZLIB
  einheit_adapter_fw_policy
  libf-terminal
  einheit_adapter_fw_features
  libf-counters
  libf-rules
  libf-policy
  libf-sha256
  libf-sysconfig
  libf-lease
  nlohmann_json::nlohmann_json
  # einheit-ui's render library, no Crow: the number formatter every
  # count, rate and size of a page is written with.
  ui_render
  # The Changes area reads YAML the model has no words for key by key.
  yaml-cpp::yaml-cpp
  # My account and Settings, Access: what a name and a password must
  # be, as the framework's account file has them.
  einheit_ui_auth
)

add_library(einheit_ui_adapter_fw STATIC
  src/ui_adapter.cc
)

target_include_directories(einheit_ui_adapter_fw PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(einheit_ui_adapter_fw PUBLIC
  einheit_ui
  einheit_cli
  einheit_ui_adapter_fw_views
  libf-engine
  # Settings, SSH: the box's host keys (f/ssh/pubkey.h).
  libf-ssh
  nlohmann_json::nlohmann_json
)

# F_UI_FW_TEMPLATES_DIR is decided in the top-level CMakeLists.txt: the
# source tree for a development build, the installed tree otherwise.
# The install rule for these pages is there too, beside the framework's.
target_compile_definitions(einheit_ui_adapter_fw PRIVATE
  EINHEIT_UI_ADAPTER_FW_TEMPLATES_DIR="${F_UI_FW_TEMPLATES_DIR}"
  EINHEIT_UI_ADAPTER_FW_ASSETS_DIR="${F_UI_FW_ASSETS_DIR}"
  EINHEIT_UI_ADAPTER_FW_VOCAB="${F_UI_FW_VOCAB}"
)

# The framework's widget gallery (/dev/widgets) is a page of a
# development build: the release and ci presets, which turn
# F_EMBED_SOURCE_PATHS off, do not route it.
if(F_EMBED_SOURCE_PATHS)
  target_compile_definitions(einheit_ui_adapter_fw PRIVATE
    F_UI_DEV_GALLERY=1)
endif()

# The words the editor completes from, read out of fwl itself at build
# time (tools/fwl_vocab.py): its fields, enums and grammar. A field fwl
# gained with no sentence of documentation there fails this step.
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_custom_command(
  OUTPUT ${CMAKE_BINARY_DIR}/fwl-vocab.json
  COMMAND ${Python3_EXECUTABLE}
          ${CMAKE_CURRENT_SOURCE_DIR}/tools/fwl_vocab.py
          ${PROJECT_SOURCE_DIR}/fwl/fwl
          ${CMAKE_BINARY_DIR}/fwl-vocab.json
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tools/fwl_vocab.py
          ${PROJECT_SOURCE_DIR}/fwl/fwl/ast.py
          ${PROJECT_SOURCE_DIR}/fwl/fwl/grammar.lark
  COMMENT "FWL vocabulary for the dashboard's editor"
  VERBATIM
)
add_custom_target(fwl_vocab ALL
  DEPENDS ${CMAKE_BINARY_DIR}/fwl-vocab.json)
add_dependencies(einheit_ui_adapter_fw fwl_vocab)
