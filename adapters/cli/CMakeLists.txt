add_library(einheit_adapter_fw STATIC
  src/adapter.cc
  src/cli_theme.cc
  src/help_topics.cc
  # `show log`, `logs`, `log explore`: what they decide, how the
  # explorer is drawn, and how the shell runs them.
  src/log_command.cc
  src/log_explorer.cc
  src/log_explorer_ui.cc
  src/log_view.cc
  src/login_shell.cc
  src/password_prompt.cc
  src/pipeline.cc
  src/reference.cc
  src/verbs.cc
  src/locked.cc
  src/policy_editor.cc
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
  # The rule builder, table and zone declarations, and the diff, check
  # and tests of a change: shared with the console.
  einheit_adapter_fw_policy
  # Which commands exist on this box (the feature switches).
  einheit_adapter_fw_features
  libf-counters
  libf-rules
  libf-sysconfig
  # SSH keys and host keys (`show ssh`, `add ssh key`).
  libf-ssh
  libf-lease
  libf-policy
  # The candidate-key contract shared with f-confd: the CLI names the
  # revision, the daemon applies it.
  libf-confd
  # Why a control socket did not answer (`f/control_socket.h`): a
  # refused socket is told from a daemon that is down.
  libf-control-socket
  # `set ui user`: the web UI's accounts are created here, with the
  # framework's Crow-free half of its auth (hashing + the file).
  einheit_ui_auth
  nlohmann_json::nlohmann_json
  cppzmq
)
