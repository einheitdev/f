include(GoogleTest)

file(GLOB_RECURSE test_sources
  CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/test_*.cc"
)

# The core's own build (F_CORE_ONLY) has the engine, the system model
# and the policy, and none of the CLI, the console, the CNI plugin or
# the configuration daemon: their tests are not built there.
set(F_NOT_CORE_TESTS
  "^test_(fw_|ui_|lease|cni|terminal|probe|ssh|confd)")

foreach(test_source ${test_sources})
  get_filename_component(test_name ${test_source} NAME_WE)
  if(F_CORE_ONLY AND test_name MATCHES "${F_NOT_CORE_TESTS}")
    continue()
  endif()
  add_executable(${test_name} ${test_source})
  # Shared test helpers, included as "support/<name>.h".
  target_include_directories(${test_name} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
  )
  if(test_name MATCHES "^test_fw_")
    target_link_libraries(${test_name} PRIVATE
      einheit_adapter_fw
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_ui_")
    target_link_libraries(${test_name} PRIVATE
      einheit_ui_adapter_fw_views
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_l7_(eval|facts|gateway|http|proxy_v2|quic|reassembly|segments|table_delta|tls)$")
    # f-l7's core library alone: no engine, no BPF.
    target_link_libraries(${test_name} PRIVATE
      libf-l7
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_l7_(broker|daemon|decided|handoff|health|intake|policy_store|raw_socket|refusal|report|seccomp|terminate)$")
    # f-l7 the daemon: its state machine and the handoff, with fakes.
    target_link_libraries(${test_name} PRIVATE
      libf-l7d
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_sysconfig")
    target_link_libraries(${test_name} PRIVATE
      libf-sysconfig
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_policy")
    target_link_libraries(${test_name} PRIVATE
      libf-policy
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_lease")
    target_link_libraries(${test_name} PRIVATE
      libf-lease
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_cni")
    # cppzmq for the one test that holds f-cni's own ZMTP client against
    # a real libzmq REP socket; the plugin itself links no libzmq.
    target_link_libraries(${test_name} PRIVATE
      libf-cni
      cppzmq
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_terminal")
    target_link_libraries(${test_name} PRIVATE
      libf-terminal
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_probe")
    target_link_libraries(${test_name} PRIVATE
      libf-probe
      GTest::gtest_main
    )
  elseif(test_name MATCHES "^test_ssh")
    target_link_libraries(${test_name} PRIVATE
      libf-ssh
      GTest::gtest_main
    )
    # The typed field's vectors, which the keys are held to.
    target_compile_definitions(${test_name} PRIVATE
      F_UI_WIDGET_VECTORS="${F_UI_SOURCE_DIR}/tests/widget_vectors.json"
    )
  elseif(test_name MATCHES "^test_confd")
    target_link_libraries(${test_name} PRIVATE
      libf-confd
      GTest::gtest_main
    )
  else()
    target_link_libraries(${test_name} PRIVATE
      libf-engine
      GTest::gtest_main
    )
  endif()
  # The apply path owns the lifecycle of the units the model implies,
  # so anything that drives an apply needs a systemd to drive. This is
  # a fake systemctl that keeps a real unit table on disk: a test can
  # start it from `stopped` and prove the transition, which a stub that
  # answers the same thing before and after cannot.
  target_compile_definitions(${test_name} PRIVATE
    F_SOURCE_DIR="${PROJECT_SOURCE_DIR}"
    F_FAKE_SYSTEMCTL="${CMAKE_CURRENT_SOURCE_DIR}/support/fake_systemctl.py"
  )
  if(NOT CMAKE_CROSSCOMPILING)
    gtest_discover_tests(${test_name}
      DISCOVERY_TIMEOUT 10
      PROPERTIES TIMEOUT 30
    )
  endif()
endforeach()

# fwd's kept IPv6 forwarding is updated by f-sysconf's apply; the test
# of a stop, an apply and a start holds the two together.
target_link_libraries(test_ipv6_forwarding PRIVATE libf-sysconfig)

# A policy directory is assembled by fwl and by f::policy alike; both
# are held to the same vectors.
target_link_libraries(test_policy_files PRIVATE nlohmann_json::nlohmann_json)
target_compile_definitions(test_policy_files PRIVATE
  F_POLICYDIR_VECTORS="${PROJECT_SOURCE_DIR}/fwl/tests/unit/data/policydir_vectors.json"
)

# The editor's FWL vocabulary is generated from fwl itself; this checks
# the generator against the compiler's own lists.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND AND NOT F_CORE_ONLY)
  add_test(NAME UiFwlVocabulary
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/ui/check_fwl_vocab.py
            ${PROJECT_SOURCE_DIR})
  # The browser test's own bounds: memory, time, buffers (bounded.py).
  add_test(NAME UiE2eBounds
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/ui/test_bounded.py)
  # The console never opens the browser's own confirm, prompt or alert.
  add_test(NAME UiNoNativeDialogs
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/ui/check_no_native_dialogs.py
            ${PROJECT_SOURCE_DIR}/adapters/ui/assets
            ${PROJECT_SOURCE_DIR}/adapters/ui/templates
            ${F_UI_SOURCE_DIR}/assets/console
            ${F_UI_SOURCE_DIR}/templates)
endif()

# The CLI's pipeline is tested against a fake fd that runs fd's own
# confirm-window state machine, so the two cannot drift apart.
if(TARGET test_fw_pipeline)
  target_link_libraries(test_fw_pipeline PRIVATE libf-policy-confirm)
endif()

# The system pipeline spells f-confd's two candidate keys itself, so
# that the views need no daemon header; its test holds them against
# the daemon's own.
if(TARGET test_ui_system_change)
  target_link_libraries(test_ui_system_change PRIVATE libf-confd)
endif()

# The page test renders the real .inja files, so it needs the template
# engine and the directory the adapter ships. A view model that keeps
# the four kinds of empty apart and a template that draws all four as
# an empty table is still a blank screen; only rendering catches that.
if(TARGET test_ui_pages)
  target_link_libraries(test_ui_pages PRIVATE ui_render)
  target_compile_definitions(test_ui_pages PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

# The Changes area's page, rendered for each scene.
# Filtering by name (test_ui_l7.cc): the Names page and the Rules
# template, rendered.
if(TARGET test_ui_l7)
  target_link_libraries(test_ui_l7 PRIVATE ui_render)
  target_compile_definitions(test_ui_l7 PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

if(TARGET test_ui_changes_pages)
  target_link_libraries(test_ui_changes_pages PRIVATE ui_render)
  target_compile_definitions(test_ui_changes_pages PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

# Settings, History: its views and its two pages, rendered.
if(TARGET test_ui_config_history)
  target_link_libraries(test_ui_config_history PRIVATE ui_render)
  target_compile_definitions(test_ui_config_history PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

# Settings, Monitoring: its template, rendered.
if(TARGET test_ui_monitoring)
  target_link_libraries(test_ui_monitoring PRIVATE ui_render
    OpenSSL::Crypto)
  target_compile_definitions(test_ui_monitoring PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

# Settings, Backup: the stored backups' view and the page, rendered.
if(TARGET test_ui_backups)
  target_link_libraries(test_ui_backups PRIVATE ui_render)
  target_compile_definitions(test_ui_backups PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

# The console's Logs and the CLI's `show log` against each other: the
# same flags for one filter, the same export line.
if(TARGET test_ui_log_parity)
  target_link_libraries(test_ui_log_parity PRIVATE einheit_adapter_fw)
endif()

# Settings, Logs: its template, rendered.
if(TARGET test_ui_logs)
  target_link_libraries(test_ui_logs PRIVATE ui_render)
  target_compile_definitions(test_ui_logs PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

# Settings, Updates: its view and its two templates, rendered.
if(TARGET test_ui_ssh)
  target_link_libraries(test_ui_ssh PRIVATE ui_render)
  target_compile_definitions(test_ui_ssh PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

# My account and Settings, Access: their views and pages, rendered.
if(TARGET test_ui_account)
  target_link_libraries(test_ui_account PRIVATE ui_render)
  target_compile_definitions(test_ui_account PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

if(TARGET test_ui_updates)
  target_link_libraries(test_ui_updates PRIVATE ui_render)
  target_compile_definitions(test_ui_updates PRIVATE
    FW_TEMPLATES_DIR="${PROJECT_SOURCE_DIR}/adapters/ui/templates"
    FW_FRAMEWORK_TEMPLATES_DIR="${F_UI_SOURCE_DIR}/templates"
  )
endif()

# PTY suite. Drives `einheit-f` on a pseudo-terminal — the only way to
# reach `?`, TAB, Ctrl-R, the arrow keys and the full-screen history
# explorer. The office-deployment rehearsal found three defects in
# exactly this surface that no test could have; this is that test.
# It brings up its own `f-confd` in a scratch tree with --no-activate,
# so it reloads nothing on the machine running it.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_FOUND AND NOT CMAKE_CROSSCOMPILING
    AND TARGET einheit-f AND TARGET f-confd)
  add_test(NAME PtyShell
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/pty/suite_shell.py
            $<TARGET_FILE:einheit-f> $<TARGET_FILE:f-confd>)
  set_tests_properties(PtyShell PROPERTIES TIMEOUT 600)
  # The external editor: a program that takes the terminal, a first-use
  # prompt that waits for an answer, and a lock held across an editor
  # session — which only means anything if a SECOND process can look at
  # it while the first is blocked inside waitpid. None of it is
  # reachable from a test that calls the adapter.
  add_test(NAME PtyEditor
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/pty/suite_editor.py
            $<TARGET_FILE:einheit-f>)
  set_tests_properties(PtyEditor PROPERTIES TIMEOUT 600)
  # The editor in the console's terminal: a transient systemd unit as a
  # user that exists only while it runs, and every escape typed into
  # every editor. It needs root and systemd as PID 1 and says skipped
  # anywhere else; tests/pty/editor_box.py runs it in a container.
  add_test(NAME PtyEditorSandbox
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/pty/suite_editor_sandbox.py
            $<TARGET_FILE:einheit-f>)
  set_tests_properties(PtyEditorSandbox PROPERTIES TIMEOUT 1200)
  # `apply system auto`: a real f-confd in a scratch tree, a real
  # check process, and a real terminal. The claim it tests cannot be
  # made in-process — the check runs in the daemon, outlives the
  # session that armed it, and is killed from outside.
  add_test(NAME PtyCommitAuto
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/pty/suite_commit_auto.py
            $<TARGET_FILE:einheit-f> $<TARGET_FILE:f-confd>)
  set_tests_properties(PtyCommitAuto PROPERTIES TIMEOUT 900)
  # `show log ... follow` ended by Ctrl-C, and `log explore` following,
  # pausing and searching, plain and --locked: a real f-confd running
  # the journal verb over a journalctl the suite writes lines into.
  add_test(NAME PtyLog
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/pty/suite_log.py
            $<TARGET_FILE:einheit-f> $<TARGET_FILE:f-confd>)
  set_tests_properties(PtyLog PROPERTIES TIMEOUT 600)
  # See cli/tests/CMakeLists.txt: a pty suite that decides a command
  # has finished by waiting for the prompt reads too early on a loaded
  # machine, and a suite that fails when the box is busy is a suite
  # people learn to ignore.
  set_tests_properties(PtyShell PtyEditor PtyEditorSandbox PtyCommitAuto
                       PtyLog PROPERTIES RUN_SERIAL TRUE)
  # Run as a user who is not an admin they have nothing to drive, and
  # say so (tests/pty/role.py) instead of failing case by case.
  set_tests_properties(PtyShell PtyEditor PtyEditorSandbox PtyCommitAuto
                       PtyLog PROPERTIES SKIP_RETURN_CODE 77)
  # The driver lives in the framework's tree, which may be the pinned
  # fetch rather than a sibling checkout.
  set_tests_properties(PtyShell PtyEditor PtyEditorSandbox PtyCommitAuto
                       PtyLog
                       PROPERTIES ENVIRONMENT "F_CLI_DIR=${F_CLI_SOURCE_DIR}")
endif()

# f-l7's fuzz targets without libFuzzer: each runs once over its seed
# corpus (tests/fuzz/corpus/<target>), so every build replays every
# seed and every crash ever found and kept there. The libFuzzer build
# itself is F_FUZZ (tests/fuzz/CMakeLists.txt).
foreach(target tls http reassembly packets ruleset quic table_delta)
  add_executable(l7_fuzz_replay_${target}
    ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_l7_${target}.cc
    ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/replay_main.cc)
  target_include_directories(l7_fuzz_replay_${target} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/fuzz ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(l7_fuzz_replay_${target} PRIVATE libf-l7)
  add_test(NAME L7FuzzCorpus.${target}
    COMMAND l7_fuzz_replay_${target}
            ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${target})
endforeach()

# What the parsers make of a file, as JSON: the C++ side of the
# differential test against fwl's own parser (tests/fuzz/differential.py).
add_executable(l7_dump ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/l7_dump.cc)
target_include_directories(l7_dump PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(l7_dump PRIVATE libf-l7)
if(Python3_FOUND)
  # The C++ parsers against fwl/fwl/l7_parse.py over the seed corpus;
  # skipped (77) until that parser exists (milestone 2).
  add_test(NAME L7Differential
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/differential.py
            --dump $<TARGET_FILE:l7_dump> --repo ${PROJECT_SOURCE_DIR})
  set_tests_properties(L7Differential PROPERTIES SKIP_RETURN_CODE 77)
  # The compiled l7.json test_l7_eval reads is what fwl writes.
  add_test(NAME L7RulesetFixture
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/check_ruleset_fixture.py
            ${PROJECT_SOURCE_DIR})
  set_tests_properties(L7RulesetFixture PROPERTIES SKIP_RETURN_CODE 77)
  # The corpus tools' framing, splitting and program encoding.
  add_test(NAME L7CorpusTools
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/test_corpus_tools.py)
endif()
