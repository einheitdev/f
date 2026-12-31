cmake_minimum_required(VERSION 3.20...4.20)

# ============================================================================
# Compiler Selection — MUST be before project()
# ============================================================================
if(NOT CMAKE_CROSSCOMPILING
    AND NOT DEFINED CMAKE_C_COMPILER
    AND NOT DEFINED CMAKE_CXX_COMPILER)
  find_program(_clang clang)
  find_program(_clangpp clang++)
  if(_clang AND _clangpp)
    set(CMAKE_C_COMPILER "${_clang}"
      CACHE FILEPATH "C compiler" FORCE)
    set(CMAKE_CXX_COMPILER "${_clangpp}"
      CACHE FILEPATH "C++ compiler" FORCE)
  endif()
  unset(_clang CACHE)
  unset(_clangpp CACHE)
endif()

# The release version lives in VERSION and nowhere else. fwl reads the
# same file (fwl/fwl/VERSION is a link to it), so the compiler and the
# daemon cannot be released under two different numbers.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" F_VERSION_FILE
  LIMIT_COUNT 1)
string(STRIP "${F_VERSION_FILE}" F_VERSION_FILE)
# Between releases VERSION is X.Y.Z-dev (SemVer, which Helm requires):
# project() takes the numbers alone, `show version` and the package the
# whole string (the .deb as X.Y.Z~dev, which dpkg orders before X.Y.Z).
if(NOT F_VERSION_FILE MATCHES "^([0-9]+\\.[0-9]+\\.[0-9]+)(-[0-9A-Za-z.]+)?$")
  message(FATAL_ERROR "VERSION ${F_VERSION_FILE}: not X.Y.Z or X.Y.Z-dev")
endif()
set(F_VERSION_NUMBER ${CMAKE_MATCH_1})
set(F_VERSION ${F_VERSION_FILE})

project(f
  LANGUAGES C CXX
  DESCRIPTION "eBPF firewall"
  VERSION ${F_VERSION_NUMBER}
)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  ${CMAKE_CURRENT_SOURCE_DIR}/VERSION)

include(GNUInstallDirs)

option(F_BUILD_TESTS
  "Build the test suite (fetches googletest)" ON)
# ON, a development build looks for templates in the source tree, so
# `./build/einheit-f-ui` works without an install. OFF, the binaries
# carry installed paths only, and source paths are mapped out of debug
# info and __FILE__: a shipped binary should not name the directory it
# was built in. The release preset turns this off.
option(F_EMBED_SOURCE_PATHS
  "Compile source-tree paths into the binaries (development)" ON)

# A build in a tree with no git (a source tarball, a container build
# with .git excluded) can be told what it is. Empty means "ask git".
set(F_GIT_SHA "" CACHE STRING
  "Override the f commit stamped into the binaries")
set(F_CLI_GIT_SHA "" CACHE STRING
  "Override the einheit-cli commit stamped into the binaries")
set(F_UI_GIT_SHA "" CACHE STRING
  "Override the einheit-ui commit stamped into the binaries")

# ON, only the firewall is built: fwd, fctl and the compiler fwl, the
# f-firewall-core package. It needs neither framework and fetches
# nothing: every library comes from the system (cmake/system_deps.cmake
# names the Debian packages), which is what lets the core build from
# its own source tarball with the network off (`ci/build.py
# dist-core`, packaging/debian-core).
option(F_CORE_ONLY
  "Build only fwd, fctl and fwl, against system libraries" OFF)

# Where cli and ui come from. Must precede the version stamp, which
# names their commits too.
if(F_CORE_ONLY)
  set(F_CLI_SOURCE_DIR "")
  set(F_UI_SOURCE_DIR "")
  set(F_CLI_SOURCE_DIR_ORIGIN "none")
  set(F_UI_SOURCE_DIR_ORIGIN "none")
else()
  include("cmake/frameworks.cmake")
endif()

if(NOT F_EMBED_SOURCE_PATHS)
  add_compile_options(
    -ffile-prefix-map=${CMAKE_SOURCE_DIR}=f
    -ffile-prefix-map=${CMAKE_BINARY_DIR}=build)
  if(NOT F_CORE_ONLY)
    add_compile_options(
      -ffile-prefix-map=${F_CLI_SOURCE_DIR}=cli
      -ffile-prefix-map=${F_UI_SOURCE_DIR}=ui)
  endif()
endif()

# Build identity, regenerated on every build. See
# cmake/StampVersion.cmake for why this is not a configure_file.
set(F_VERSION_HEADER ${CMAKE_BINARY_DIR}/generated/f/version.h)
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/generated/f)
add_custom_target(f-version ALL
  COMMAND ${CMAKE_COMMAND}
          -DSRC_DIR=${CMAKE_SOURCE_DIR}
          -DCLI_DIR=${F_CLI_SOURCE_DIR}
          -DUI_DIR=${F_UI_SOURCE_DIR}
          -DCLI_ORIGIN=${F_CLI_SOURCE_DIR_ORIGIN}
          -DUI_ORIGIN=${F_UI_SOURCE_DIR_ORIGIN}
          -DGIT_SHA_OVERRIDE=${F_GIT_SHA}
          -DCLI_SHA_OVERRIDE=${F_CLI_GIT_SHA}
          -DUI_SHA_OVERRIDE=${F_UI_GIT_SHA}
          -DOUT_FILE=${F_VERSION_HEADER}
          -DSHA_FILE=${CMAKE_BINARY_DIR}/generated/GIT_SHA
          -DPROJ_VERSION=${F_VERSION}
          -DBUILD_TYPE=$<CONFIG>
          -P ${CMAKE_SOURCE_DIR}/cmake/StampVersion.cmake
  BYPRODUCTS ${F_VERSION_HEADER} ${CMAKE_BINARY_DIR}/generated/GIT_SHA
  COMMENT "Stamping build identity")
include_directories(${CMAKE_BINARY_DIR}/generated)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Nothing here, nor in cli or ui, is a C++ module. With C++23 and
# CMake >= 3.28 every source is still scanned for module dependencies,
# which needs clang-scan-deps (Debian's clang-tools) on the build
# machine — a dependency nothing declared, found when a clean container
# could not build. Turning the scan off removes both the dependency and
# a step per source.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Detect and select fastest available ELF linker.
if(UNIX)
  set(_found_linker FALSE)
  foreach(_ld mold lld gold)
    execute_process(
      COMMAND "${CMAKE_COMMAND}" -E env LC_ALL=C which ${_ld}
      OUTPUT_VARIABLE _path
      RESULT_VARIABLE _res
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET
    )
    if(_res EQUAL 0 AND _path)
      execute_process(
        COMMAND "${_path}" --version
        RESULT_VARIABLE _ld_works
        OUTPUT_QUIET ERROR_QUIET
      )
      if(_ld_works EQUAL 0)
        message(STATUS "Using linker: ${_ld} at ${_path}")
        set(CMAKE_EXE_LINKER_FLAGS
            "${CMAKE_EXE_LINKER_FLAGS} -fuse-ld=${_ld}")
        set(CMAKE_SHARED_LINKER_FLAGS
            "${CMAKE_SHARED_LINKER_FLAGS} -fuse-ld=${_ld}")
        set(CMAKE_MODULE_LINKER_FLAGS
            "${CMAKE_MODULE_LINKER_FLAGS} -fuse-ld=${_ld}")
        set(_found_linker TRUE)
        break()
      endif()
    endif()
  endforeach()

  if(NOT _found_linker)
    message(STATUS
      "No mold/lld/gold found; using default ld with "
      "-Wl,--start-group")
    set(CMAKE_EXE_LINKER_FLAGS
        "${CMAKE_EXE_LINKER_FLAGS} -Wl,--start-group")
  endif()
endif()

# Debug flags.
if(CMAKE_BUILD_TYPE MATCHES Debug)
  message(STATUS "Debug mode — adding debug flags.")
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    set(CMAKE_C_FLAGS_DEBUG
        "${CMAKE_C_FLAGS_DEBUG} -O0 -g -fno-omit-frame-pointer")
    set(CMAKE_CXX_FLAGS_DEBUG
        "${CMAKE_CXX_FLAGS_DEBUG} -O0 -g -fno-omit-frame-pointer")
    find_program(LLDB_EXECUTABLE lldb)
    if(LLDB_EXECUTABLE)
      set(CMAKE_C_FLAGS_DEBUG
          "${CMAKE_C_FLAGS_DEBUG} -glldb")
      set(CMAKE_CXX_FLAGS_DEBUG
          "${CMAKE_CXX_FLAGS_DEBUG} -glldb")
      message(STATUS "LLDB detected — adding -glldb.")
    endif()
  endif()
endif()

message(STATUS "Build system: ${CMAKE_GENERATOR}")
message(STATUS "C compiler: ${CMAKE_C_COMPILER}")
message(STATUS "C++ compiler: ${CMAKE_CXX_COMPILER}")

# ============================================================================
# System dependencies
# ============================================================================
find_library(BPF_LIB bpf REQUIRED)
find_path(BPF_INCLUDE_DIR bpf/libbpf.h REQUIRED)
message(STATUS "libbpf: ${BPF_LIB}")
message(STATUS "libbpf headers: ${BPF_INCLUDE_DIR}")

# ============================================================================
# Dependencies: fetched for the whole build, the system's for the core
# ============================================================================
if(F_CORE_ONLY)
  include("cmake/system_deps.cmake")
else()
  include("cmake/deps.cmake")
endif()

# No BPF program is built here. `fwl compile --bundle` emits one
# `<zone>.bpf.o` per @xdp block and compiles them with clang at policy
# time; the daemon loads what it finds under `<bundle-dir>/current`.
# `bpf/fw.bpf.c` and cmake/bpf.cmake built a second, unrelated XDP
# program that `fd` fell back to when no bundle was staged — see
# include/f/bpf_loader.h for what that fallback did on a real box.

# ============================================================================
# yaml-cpp (system, for config file parsing)
# ============================================================================
if(NOT TARGET yaml-cpp::yaml-cpp)
  find_package(yaml-cpp REQUIRED)
endif()

# ============================================================================
# System configuration model (interfaces -> zones -> services)
#
# No BPF, no ZMQ, no HTTP: the model, its validation and its backends.
# Kept separate so the CLI can reason about the appliance's network
# configuration without linking the datapath.
# ============================================================================
add_library(libf-sysconfig STATIC
  src/sysconfig/artifact.cc
  src/sysconfig/chrony.cc
  src/sysconfig/rsyslog.cc
  src/sysconfig/metrics.cc
  src/sysconfig/retention.cc
  src/sysconfig/ssh.cc
  # Atomic writes with modes, used by the sshd drop-in and libf-ssh.
  src/ssh/files.cc
  src/sysconfig/backup.cc
  src/sysconfig/dnsmasq.cc
  src/sysconfig/edit.cc
  src/sysconfig/editors.cc
  src/sysconfig/change_rules.cc
  src/sysconfig/features.cc
  src/sysconfig/ipv6.cc
  src/sysconfig/model.cc
  src/sysconfig/net.cc
  src/sysconfig/networkd.cc
  src/sysconfig/observe.cc
  src/sysconfig/parse.cc
  src/sysconfig/service_module.cc
  src/sysconfig/service_status.cc
  src/sysconfig/service_units.cc
  src/sysconfig/run.cc
  src/sysconfig/sysctl.cc
  src/sysconfig/storage.cc
  src/sysconfig/validate.cc
  src/sysconfig/yaml_shape.cc
)

target_include_directories(libf-sysconfig PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-sysconfig PUBLIC
  libf-sha256
  nlohmann_json::nlohmann_json
  yaml-cpp::yaml-cpp
)

# ============================================================================
# Policy source editing
#
# The shape of a `.fw` document — zone blocks and the statements in
# them — and nothing about what a rule means. The compiler stays the
# authority; this is what lets the CLI number a rule, remove one, and
# put a new one where it can still match.
# ============================================================================
add_library(libf-policy STATIC
  src/policy/edit.cc
  src/policy/files.cc
)

target_include_directories(libf-policy PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

# ============================================================================
# Lease / device visibility
#
# Observed state, not configuration: what dnsmasq handed out, when each
# device first appeared, and the join of the two with the model. Kept
# apart from libf-sysconfig because the model is what we declare and
# this is what actually turned up.
# ============================================================================
if(NOT F_CORE_ONLY)
add_library(libf-lease STATIC
  src/lease/journal.cc
  src/lease/lease.cc
  src/lease/view.cc
)

target_include_directories(libf-lease PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-lease PUBLIC
  libf-sysconfig
  nlohmann_json::nlohmann_json
)
endif()

# ============================================================================
# Named counters
#
# The name->slot table the compiler wrote, the join against the map,
# and the wire shape both ends of that answer use. No libbpf: the CLI
# links this to READ the daemon's answer with the same vocabulary the
# daemon produced it with, and a CLI that could open a BPF map in
# process is how the removed UI counter page came to read the wrong
# maps on every box ever deployed.
# ============================================================================
add_library(libf-counters STATIC
  src/counters.cc
)

target_include_directories(libf-counters PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-counters PUBLIC
  nlohmann_json::nlohmann_json
)

# ============================================================================
# The loaded policy's rules
#
# The per-zone rule metadata the compiler wrote into manifest.json,
# the availability states that keep "no rules" apart from "cannot
# ask", and the wire shape both consumers read. No libbpf here either:
# the CLI and the UI link this to READ fd's answer with the vocabulary
# fd produced it with, and neither of them ever opens a bundle
# directory — a rule table re-derived from the disk is a claim about
# the disk.
#
# SHA-256 rides along because the drift verdict is the same question
# asked of a file: the compiler records the digest of the policy text,
# and a consumer takes the digest of what is on disk now.
# ============================================================================
# sha256 stands alone rather than living inside libf-rules, because
# two libraries now need it (rules, and the config backup) and a
# static library that carries a second copy of the same symbols is a
# link error waiting for whichever binary pulls in both.
add_library(libf-sha256 STATIC
  src/sha256.cc
)

target_include_directories(libf-sha256 PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

add_library(libf-rules STATIC
  src/rules.cc
)

target_link_libraries(libf-rules PUBLIC libf-sha256)

target_include_directories(libf-rules PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-rules PUBLIC
  nlohmann_json::nlohmann_json
)

# ============================================================================
# Control socket access
#
# Which group a daemon grants its socket to, and what a client says
# when it was not let in. fd and f-confd link it to bind; the dashboard
# links it to explain. No libbpf and no ZMQ: it is chown, chmod, stat
# and one connect.
# ============================================================================
add_library(libf-control-socket STATIC
  src/control_socket.cc
)

target_include_directories(libf-control-socket PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-control-socket PUBLIC
  yaml-cpp::yaml-cpp
)

# ============================================================================
# The confirm window of a policy change (f/policy_confirm.h): who
# opened it, what goes back, and the ways it ends. A library of its
# own, with no libbpf and no ZMQ, so the CLI's tests can stand a fake
# fd on the real state machine.
# ============================================================================
add_library(libf-policy-confirm STATIC
  src/policy_confirm.cc
)

target_include_directories(libf-policy-confirm PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-policy-confirm PUBLIC
  libf-sysconfig
  libf-policy
  nlohmann_json::nlohmann_json
)

# ============================================================================
# Engine library (BPF + ZMQ, no HTTP)
# ============================================================================
add_library(libf-engine STATIC
  src/bpf_loader.cc
  src/bundle_guard.cc
  src/bundle_verify.cc
  src/config.cc
  src/drop_events.cc
  src/verdicts.cc
  src/flow_events.cc
  src/engine.cc
  src/health.cc
  src/l7_companion.cc
  src/l7_gateway_host.cc
  src/l7_host.cc
  src/l7_tables.cc
  src/l7_guard.cc
  src/l7_local.cc
  src/l7_status.cc
  src/l7_term.cc
  src/libbpf_log.cc
  src/recompile.cc
  src/reload.cc
  src/components.cc
  src/egress_mgr.cc
  src/endpoints.cc
  src/link_watch.cc
  src/nat_mgr.cc
  src/neigh_mgr.cc
  src/observe.cc
  src/ipv6_forwarding.cc
  src/route_mgr.cc
  src/services.cc
  src/sockets.cc
  src/tables.cc
  src/tc_egress.cc
  src/watcher.cc
  src/xdp_modes.cc
  src/xdp_ownership.cc
)

target_include_directories(libf-engine PUBLIC
  ${PROJECT_SOURCE_DIR}/include
  ${BPF_INCLUDE_DIR}
)

target_link_libraries(libf-engine PUBLIC
  libf-l7d
  libf-control-socket
  libf-policy-confirm
  libf-counters
  libf-rules
  libf-sysconfig
  ${BPF_LIB}
  nlohmann_json::nlohmann_json
  cppzmq
  spdlog::spdlog
  yaml-cpp::yaml-cpp
  pthread
)
# engine.cc includes the stamped f/version.h. Without an explicit edge
# the C++20 module scan of a fresh tree runs before the stamp exists and
# the build fails; an old build dir hides this by keeping a stale header.
add_dependencies(libf-engine f-version)

# ============================================================================
# f-l7's core library (f.planning LAYER7_PHASE1.md milestone 3): the
# reassembler, the TLS ClientHello and HTTP request-head parsers, the
# evaluator over l7.json, the QUIC Initial reader, and the builders of
# re-injected segments and RSTs. Pure functions over bytes: no sockets,
# no BPF, nothing fetched (nlohmann-json3-dev is the core's own, and
# the QUIC reader's AES and HMAC are the system's libcrypto,
# libssl-dev), so it builds with F_CORE_ONLY.
# tests/fuzz builds the same sources again under the sanitizers.
# ============================================================================
set(F_L7_SOURCES
  src/l7/eval.cc
  src/l7/facts.cc
  src/l7/gateway.cc
  src/l7/http.cc
  src/l7/name.cc
  src/l7/proxy_v2.cc
  src/l7/quic.cc
  src/l7/reassembly.cc
  src/l7/ruleset.cc
  src/l7/segments.cc
  src/l7/table_delta.cc
  src/l7/tls.cc
)
add_library(libf-l7 STATIC ${F_L7_SOURCES})
target_include_directories(libf-l7 PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)
target_link_libraries(libf-l7 PUBLIC
  nlohmann_json::nlohmann_json
  OpenSSL::Crypto
)

# f-l7 the daemon's pieces (milestone 4): the flow state machine, the
# handoff from fwd, the raw sockets, and the park's ABI over map
# descriptors. fwd links it for the ABI, the handoff and the sockets
# it makes; f-l7 for all of it. System libraries alone (libbpf).
add_library(libf-l7d STATIC
  src/l7_abi.cc
  src/l7/broker.cc
  src/l7/daemon.cc
  src/l7/daemon_quic.cc
  src/l7/decided.cc
  src/l7/handoff.cc
  src/l7/health.cc
  src/l7/intake.cc
  src/l7/policy_store.cc
  src/l7/proxy_hold.cc
  src/l7/raw_socket.cc
  src/l7/refusal.cc
  src/l7/report.cc
  src/l7/seccomp.cc
  src/l7/terminate.cc
)
target_include_directories(libf-l7d PUBLIC
  ${PROJECT_SOURCE_DIR}/include
  ${BPF_INCLUDE_DIR}
)
target_link_libraries(libf-l7d PUBLIC
  libf-l7
  ${BPF_LIB}
  pthread
)

# ============================================================================
# fwd: the BPF engine daemon, run as fd.service. The program was `fd`
# until 0.17; Debian's fdclone owns /usr/bin/fd, and the unit keeps its
# name.
# ============================================================================
add_executable(fwd cmd/fwd.cc)
target_link_libraries(fwd PRIVATE
  libf-engine CLI11::CLI11 yaml-cpp::yaml-cpp)

# ============================================================================
# f-l7: decides the flows a policy holds for Layer 7 rules, with what
# fwd hands it and no capability of its own (deploy/systemd/f-l7.service).
# ============================================================================
add_executable(f-l7 cmd/f_l7.cc)
target_link_libraries(f-l7 PRIVATE
  libf-l7d CLI11::CLI11 spdlog::spdlog nlohmann_json::nlohmann_json)

# ============================================================================
# fctl: engine control CLI
# ============================================================================
add_executable(fctl cmd/fctl.cc)
target_include_directories(fctl PRIVATE
  ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(fctl PRIVATE
  libf-engine CLI11::CLI11)

# Everything from here to the install rules is the rest of f: the CLI,
# the console, the appliance and Kubernetes, with the frameworks.
if(NOT F_CORE_ONLY)

# ============================================================================
# CNI plugin (RELEASE_GAP_MAP IV-A2)
#
# The CNI contract, host-local IPAM, the veth plumbing and a ZMTP
# client for fd's socket. No libzmq, no spdlog, no libbpf: f-cni runs on
# the node outside f's image, so it links nothing it would have to find
# there (include/f/cni/zmtp.h).
# ============================================================================
add_library(libf-cni STATIC
  src/cni/dataplane.cc
  src/cni/ipam.cc
  src/cni/plugin.cc
  src/cni/spec.cc
  src/cni/zmtp.cc
)

target_include_directories(libf-cni PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-cni PUBLIC
  libf-sha256
  nlohmann_json::nlohmann_json
)

# ============================================================================
# einheit-cli framework (cmake/frameworks.cmake says where from)
# ============================================================================
set(EINHEIT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(EINHEIT_BUILD_ADAPTERS OFF CACHE BOOL "" FORCE)
# f ships its own binaries, not the framework's headers and archives.
set(EINHEIT_INSTALL_DEVEL OFF CACHE BOOL "" FORCE)
add_subdirectory(
  ${F_CLI_SOURCE_DIR}
  ${CMAKE_BINARY_DIR}/_deps/einheit-cli
  EXCLUDE_FROM_ALL
)

# ============================================================================
# einheit-ui framework (cmake/frameworks.cmake says where from)
# ============================================================================
set(EINHEIT_UI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(EINHEIT_UI_BUILD_ADAPTERS OFF CACHE BOOL "" FORCE)
set(EINHEIT_UI_BUILD_BINARY OFF CACHE BOOL "" FORCE)
set(EINHEIT_UI_CLI_DIR ${F_CLI_SOURCE_DIR} CACHE PATH "" FORCE)
add_subdirectory(
  ${F_UI_SOURCE_DIR}
  ${CMAKE_BINARY_DIR}/_deps/einheit-ui
  EXCLUDE_FROM_ALL
)

# ============================================================================
# SSH: public keys, the key store and the OS accounts of console users
# (f/ssh/). The keys are judged by einheit-ui's typed field
# `ssh-pubkey`, the function the browser runs, so it links einheit_ui
# for that one object; the accounts read the console's users file.
# ============================================================================
add_library(libf-ssh STATIC
  src/ssh/pubkey.cc
  src/ssh/keystore.cc
  src/ssh/accounts.cc
)
target_include_directories(libf-ssh PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(libf-ssh PUBLIC
  libf-sysconfig
  libf-sha256
  einheit_ui
  einheit_ui_auth
  nlohmann_json::nlohmann_json
)

# ============================================================================
# System config plane (confd backend)
#
# The system configuration as a confd ConfigBackend, so `apply system`
# gets candidate/commit/rollback and — the reason it exists — the
# server-side commit-confirmed revert timer.
# ============================================================================
add_library(libf-confd STATIC
  src/confd/system_backend.cc
  # The verb that takes the system configuration as text, and the
  # change rules held against every apply.
  src/confd/system_verbs.cc
  # The console's first account, behind a one-time setup code, and
  # its certificate: written by this daemon because the console may
  # write nothing under /etc/f.
  src/confd/console_setup.cc
  # The door to the box's own update: runs f-update for a client that
  # may not run apt (f/confd/update_verb.h).
  src/confd/update_verb.cc
  src/confd/observe_verbs.cc
  src/confd/journal_verb.cc
  # The door to the box's stored backups (f/confd/backup_verb.h).
  src/confd/backup_verb.cc
  # The door to the configuration's history (f/confd/history_verb.h).
  src/confd/history_verb.cc
  src/confd/service_verb.cc
  # SSH keys handed to the one writer of the key store
  # (f/confd/ssh_verbs.h).
  src/confd/ssh_verbs.cc
  # The four health checks `commit auto` can arm. They live beside the
  # backend because they are what f-confd — the process that owns the
  # revert timer — needs in order to confirm a window itself, and a
  # probe that ran anywhere else could not confirm a commit that just
  # cut off management.
  src/health_probes.cc
)

target_include_directories(libf-confd PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-confd PUBLIC
  libf-control-socket
  libf-sysconfig
  libf-ssh
  libf-counters
  einheit_cli
  einheit_ui_auth
  OpenSSL::Crypto
  cppzmq
)

# ============================================================================
# f-confd — configuration daemon (owns the anti-lockout revert timer)
# ============================================================================
add_executable(f-confd cmd/f_confd.cc)
target_link_libraries(f-confd PRIVATE
  libf-confd CLI11::CLI11 spdlog::spdlog)

# ============================================================================
# f-ssh-sync: the OS accounts of console users with SSH keys, run as
# f-ssh-sync.service (cmd/f_ssh_sync.cc says why it is not f-confd)
# ============================================================================
add_executable(f-ssh-sync cmd/f_ssh_sync.cc)
target_link_libraries(f-ssh-sync PRIVATE libf-ssh CLI11::CLI11)

# ============================================================================
# f-cni — the CNI plugin, static (it runs on the node, not in the image)
# ============================================================================
add_executable(f-cni cmd/f_cni.cc)
target_link_libraries(f-cni PRIVATE libf-cni)
target_link_options(f-cni PRIVATE -static)

# ============================================================================
# f-sysconf — system configuration model tool
# ============================================================================
add_executable(f-sysconf cmd/f_sysconf.cc)
target_link_libraries(f-sysconf PRIVATE
  libf-sysconfig libf-policy CLI11::CLI11)
# `save-config` stamps the backup with this build's version.
add_dependencies(f-sysconf f-version)

# ============================================================================
# f-probe — the console's unprivileged path probe (include/f/probe.h)
# ============================================================================
add_library(libf-probe STATIC src/probe.cc)
target_include_directories(libf-probe PUBLIC ${PROJECT_SOURCE_DIR}/include)
add_executable(f-probe cmd/f_probe.cc)
target_link_libraries(f-probe PRIVATE libf-probe)

# ============================================================================
# f-terminal — einheit-f on a terminal for the web console
# (include/f/terminal.h)
# ============================================================================
add_library(libf-terminal STATIC src/terminal.cc)
target_include_directories(libf-terminal PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(libf-terminal PUBLIC libf-sysconfig
  nlohmann_json::nlohmann_json util)
add_executable(f-terminal cmd/f_terminal.cc)
target_link_libraries(f-terminal PRIVATE libf-terminal CLI11::CLI11)

# ============================================================================
# f CLI adapter
# ============================================================================
add_subdirectory(adapters/common)
add_subdirectory(adapters/cli)

# ============================================================================
# f UI adapter
# ============================================================================
# Where einheit-f-ui looks for its pages when not told otherwise. A
# development build reads the source trees; anything else reads where
# the install rules below put them, which is also what the unit passes.
set(F_UI_SHARE_DIR ${CMAKE_INSTALL_FULL_DATADIR}/einheit-ui)
if(F_EMBED_SOURCE_PATHS)
  set(F_UI_TEMPLATES_DIR ${F_UI_SOURCE_DIR}/templates)
  set(F_UI_ASSETS_DIR ${F_UI_SOURCE_DIR}/assets)
  set(F_UI_FW_TEMPLATES_DIR ${PROJECT_SOURCE_DIR}/adapters/ui/templates)
  set(F_UI_FW_ASSETS_DIR ${PROJECT_SOURCE_DIR}/adapters/ui/assets)
  set(F_UI_FW_VOCAB ${CMAKE_BINARY_DIR}/fwl-vocab.json)
else()
  set(F_UI_TEMPLATES_DIR ${F_UI_SHARE_DIR}/templates)
  set(F_UI_ASSETS_DIR ${F_UI_SHARE_DIR}/assets)
  set(F_UI_FW_TEMPLATES_DIR ${F_UI_SHARE_DIR}/templates)
  set(F_UI_FW_ASSETS_DIR ${F_UI_SHARE_DIR}/brand)
  set(F_UI_FW_VOCAB ${F_UI_SHARE_DIR}/brand/fwl-vocab.json)
endif()
add_subdirectory(adapters/ui)

# ============================================================================
# einheit-f — appliance CLI binary
# ============================================================================
add_executable(einheit-f cmd/einheit_f.cc)
target_link_libraries(einheit-f PRIVATE
  einheit_adapter_fw CLI11::CLI11)

# ============================================================================
# einheit-f-ui — appliance web UI binary
# ============================================================================
add_executable(einheit-f-ui cmd/einheit_f_ui.cc)
target_link_libraries(einheit-f-ui PRIVATE
  einheit_ui_adapter_fw CLI11::CLI11)
target_compile_definitions(einheit-f-ui PRIVATE
  EINHEIT_UI_TEMPLATES_DIR="${F_UI_TEMPLATES_DIR}"
  EINHEIT_UI_ASSETS_DIR="${F_UI_ASSETS_DIR}"
)

endif()

# ============================================================================
# Install rules
#
# What a box needs, at the paths a package puts them: binaries under
# the prefix (/usr for the release preset and the .deb), configuration
# in /etc/f, state in /var/lib/f. /run/f is a RuntimeDirectory= of the
# units, created at start and never packaged.
#
# `deploy/manifest.yaml` is the enumeration of the same set with a
# sentence on what breaks without each item and the package that ships
# it, and `f-install verify --root` checks the unpacked packages
# against it (ci/build.py does, on every build).
# `deploy/tests/test_manifest_covers_build.py` fails if the binaries
# named here and there ever disagree, and
# `deploy/tests/test_package_layout.py` if a file is in no package or
# in two.
#
# Every rule names the COMPONENT that is its package
# (cmake/package.cmake): core is f-firewall-core, the firewall alone;
# cli, console, appliance and kubernetes are einheit's packages on top
# of it; meta is the f-firewall metapackage's own documentation. The
# frameworks' own install rules (headers, the einheit-ui binary) are in
# no component of ours and in no package.
# ============================================================================
set(F_SHARE ${CMAKE_INSTALL_DATADIR}/f)
# Absolute whatever the prefix: these are the paths the daemons read
# (include/f/paths.h), not ones the install chooses. A /usr/local build
# that put them under /usr/local/etc would install a box fwd cannot
# find its configuration on.
set(F_ETC /etc/f)
set(F_STATE /var/lib/f)
set(F_LOG /var/log/f)
# Literal `lib`, not CMAKE_INSTALL_LIBDIR: on Debian that is the
# multiarch triplet, and a unit file is not an architecture-specific
# library. systemd reads <prefix>/lib/systemd/system.
set(F_UNIT_DIR lib/systemd/system)
set(F_DOC ${CMAKE_INSTALL_DATADIR}/doc)
# 0755 for every directory a package makes, whatever the umask of the
# machine that built it (lintian: non-standard-dir-perm).
set(CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
  OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE
  WORLD_READ WORLD_EXECUTE)

# ----- core: f-firewall-core -------------------------------------------------
install(TARGETS fwd fctl f-l7
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  COMPONENT core
)
# fd.service's OnFailure= helper and the tuning ordered before it.
install(PROGRAMS deploy/f_fd_retry.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-fd-retry COMPONENT core)
install(PROGRAMS deploy/f_datapath_tune.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-datapath-tune
  COMPONENT core)
# The compiler: a private package tree and the launcher that finds it.
# deploy/fwl_launcher.py says why this is not pip. fwl/fwl/VERSION is a
# link into the repository and would dangle on a box, so the file it
# points at is installed in its place.
install(PROGRAMS deploy/fwl_launcher.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME fwl COMPONENT core)
install(DIRECTORY fwl/fwl/
  DESTINATION lib/f/python/fwl
  COMPONENT core
  PATTERN "__pycache__" EXCLUDE
  PATTERN "*.pyc" EXCLUDE
  PATTERN "VERSION" EXCLUDE
)
install(FILES VERSION DESTINATION lib/f/python/fwl COMPONENT core)
# Name lists a policy may feed a `kind = fqdn` table from: the outer
# names of Encrypted Client Hello providers and public DNS-over-HTTPS
# resolvers (docs/howto/filter-by-name-with-ech.md).
install(FILES deploy/tables/ech_public_names.txt
  deploy/tables/doh_resolver_names.txt
  DESTINATION ${F_SHARE}/tables COMPONENT core)
install(FILES deploy/fd.yaml deploy/datapath.yaml
  DESTINATION ${F_SHARE} COMPONENT core)
install(FILES
  deploy/systemd/fd.service
  deploy/systemd/f-l7.service
  deploy/systemd/f-fd-retry.service
  deploy/systemd/f-datapath-tune.service
  DESTINATION ${F_UNIT_DIR}
  COMPONENT core
)
# The f-control group fwd grants its socket to, for a box no postinst
# ran on (an image): read by systemd-sysusers at boot.
install(FILES deploy/sysusers/f.conf
  DESTINATION lib/sysusers.d COMPONENT core)
# The manual pages, compressed here because a CPack package has no
# dh_compress (docs/man/).
foreach(_page fwd.1 fctl.1 fwl.1 f-l7.8 f-fd-retry.8 f-datapath-tune.8)
  string(REGEX REPLACE ".*\\." "" _section "${_page}")
  add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/man/${_page}.gz
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/man
    COMMAND gzip -9nc ${PROJECT_SOURCE_DIR}/docs/man/${_page}
            > ${CMAKE_BINARY_DIR}/man/${_page}.gz
    DEPENDS ${PROJECT_SOURCE_DIR}/docs/man/${_page}
    VERBATIM)
  list(APPEND _man_pages ${CMAKE_BINARY_DIR}/man/${_page}.gz)
  install(FILES ${CMAKE_BINARY_DIR}/man/${_page}.gz
    DESTINATION ${CMAKE_INSTALL_MANDIR}/man${_section} COMPONENT core)
endforeach()
# The directories the units and fwd expect to exist. /var/lib/f/compiled
# is where bundles live (f/paths.h); it is created empty, and a box has
# no policy until firstboot or `fwl compile --bundle` puts one there.
# /var/log/f is one of fd.service's ReadWritePaths, which refuse a
# path that does not exist.
foreach(_dir ${F_ETC} ${F_STATE} ${F_STATE}/compiled ${F_LOG})
  install(DIRECTORY DESTINATION ${_dir} COMPONENT core)
endforeach()

# The license and the changelogs, where Debian policy looks for them,
# in each package: core always, the others only in the whole build.
# Upstream's changelog compressed, as changelog.gz, and a Debian
# changelog of one entry for the package's own version.
#
# Except in the metapackage, f-firewall, whose changelog stays the
# plain file it was in the single package: f-update and the site's
# APT repository read the version's section from
# usr/share/doc/f-firewall/changelog (deploy/f_update.py,
# changes_from_deb), the updaters of older versions included.
set(F_PACKAGE_COMPONENTS core)
if(NOT F_CORE_ONLY)
  list(APPEND F_PACKAGE_COMPONENTS cli console appliance kubernetes meta)
endif()
include(cmake/package_names.cmake)
string(TIMESTAMP F_CHANGELOG_DATE "%a, %d %b %Y %H:%M:%S +0000" UTC)
set(F_DOC_BUILD ${CMAKE_BINARY_DIR}/doc)
add_custom_command(
  OUTPUT ${F_DOC_BUILD}/changelog.gz
  COMMAND ${CMAKE_COMMAND} -E make_directory ${F_DOC_BUILD}
  COMMAND gzip -9nc ${PROJECT_SOURCE_DIR}/CHANGELOG.md
          > ${F_DOC_BUILD}/changelog.gz
  DEPENDS ${PROJECT_SOURCE_DIR}/CHANGELOG.md
  VERBATIM)
set(_docs ${F_DOC_BUILD}/changelog.gz)
foreach(_component ${F_PACKAGE_COMPONENTS})
  string(TOUPPER "${_component}" _upper)
  set(_pkg ${F_PACKAGE_${_upper}})
  install(FILES LICENSE DESTINATION ${F_DOC}/${_pkg}
    RENAME copyright COMPONENT ${_component})
  if(_component STREQUAL "meta")
    install(FILES CHANGELOG.md DESTINATION ${F_DOC}/${_pkg}
      RENAME changelog COMPONENT ${_component})
    continue()
  endif()
  file(WRITE ${F_DOC_BUILD}/${_pkg}/changelog.Debian
"${_pkg} (${F_DEB_VERSION}) unstable; urgency=medium

  * Upstream version ${F_VERSION}, packaged by einheit; what changed is
    in changelog.gz.

 -- ${F_PACKAGE_MAINTAINER}  ${F_CHANGELOG_DATE}
")
  add_custom_command(
    OUTPUT ${F_DOC_BUILD}/${_pkg}/changelog.Debian.gz
    COMMAND gzip -9nc ${F_DOC_BUILD}/${_pkg}/changelog.Debian
            > ${F_DOC_BUILD}/${_pkg}/changelog.Debian.gz
    DEPENDS ${F_DOC_BUILD}/${_pkg}/changelog.Debian
    VERBATIM)
  list(APPEND _docs ${F_DOC_BUILD}/${_pkg}/changelog.Debian.gz)
  install(FILES ${F_DOC_BUILD}/changelog.gz
    ${F_DOC_BUILD}/${_pkg}/changelog.Debian.gz
    DESTINATION ${F_DOC}/${_pkg} COMPONENT ${_component})
endforeach()
add_custom_target(f-docs ALL DEPENDS ${_man_pages} ${_docs})

if(NOT F_CORE_ONLY)
# ----- cli: f-cli ------------------------------------------------------------
install(TARGETS f-sysconf f-confd einheit-f f-ssh-sync f-probe
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  COMPONENT cli
)
# f-metrics, the appliance's Prometheus endpoint, and f-events, its log
# bridge: launchers of the f_agent package, which f-agent (kubernetes)
# runs as well and which therefore lives here, the lower of the two.
install(PROGRAMS deploy/f_metrics_launcher.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-metrics COMPONENT cli)
install(PROGRAMS deploy/f_events_launcher.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-events COMPONENT cli)
install(DIRECTORY agent/f_agent/
  DESTINATION lib/f/python/f_agent
  COMPONENT cli
  PATTERN "__pycache__" EXCLUDE
  PATTERN "*.pyc" EXCLUDE
)
# f's commit, for f_agent_info's git_sha (cmake/StampVersion.cmake).
install(FILES ${CMAKE_BINARY_DIR}/generated/GIT_SHA
  DESTINATION lib/f/python/f_agent COMPONENT cli)
install(FILES deploy/system.yaml.example
  DESTINATION ${F_SHARE} COMPONENT cli)
# logrotate's rules for /var/log/f, copied to /etc/logrotate.d/f once
# (deploy/debian/cli.postinst, firstboot).
install(FILES deploy/logrotate/f DESTINATION ${F_SHARE}
  RENAME logrotate.conf COMPONENT cli)
# Reference only. Deliberately NOT installed into /etc/systemd/network:
# `10-eth0.network` sorts before the model's own `10-f-eth0.network` and
# would silently win, configuring the uplink from a v0.1 example instead
# of from /etc/f/system.yaml.
install(FILES
  deploy/networkd/10-eth0.network
  deploy/networkd/20-lan.network
  DESTINATION ${F_SHARE}/networkd
  COMPONENT cli
)
install(FILES
  deploy/systemd/f-confd.service
  deploy/systemd/f-dnsmasq.service
  deploy/systemd/f-chrony.service
  deploy/systemd/f-metrics.service
  deploy/systemd/f-events.service
  deploy/systemd/f-ssh-sync.service
  deploy/systemd/f-ssh-sync.path
  DESTINATION ${F_UNIT_DIR}
  COMPONENT cli
)
# rsyslog's fence on an f box (docs/architecture.md): a drop-in for the
# distribution's own unit, which f adds a forwarding fragment to.
install(FILES deploy/systemd/rsyslog.service.d/50-f-limits.conf
  DESTINATION ${F_UNIT_DIR}/rsyslog.service.d
  COMPONENT cli
)
install(DIRECTORY DESTINATION ${F_ETC}/generated COMPONENT cli)

# ----- console: f-console ----------------------------------------------------
# The web console, and its terminal (include/f/terminal.h), started by
# systemd for each connection to f-terminal.socket.
install(TARGETS einheit-f-ui f-terminal
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  COMPONENT console
)
install(FILES
  deploy/systemd/einheit-f-ui.service
  deploy/systemd/einheit-f-ui-notice.service
  deploy/systemd/f-terminal.socket
  deploy/systemd/f-terminal@.service
  DESTINATION ${F_UNIT_DIR}
  COMPONENT console
)
# The dashboard's pages: the framework's, from whichever tree the build
# used, and the firewall adapter's beside them under fw/.
install(DIRECTORY ${F_UI_SOURCE_DIR}/templates/
  DESTINATION ${CMAKE_INSTALL_DATADIR}/einheit-ui/templates
  COMPONENT console)
install(DIRECTORY ${F_UI_SOURCE_DIR}/assets/
  DESTINATION ${CMAKE_INSTALL_DATADIR}/einheit-ui/assets
  COMPONENT console)
install(DIRECTORY adapters/ui/templates/
  DESTINATION ${CMAKE_INSTALL_DATADIR}/einheit-ui/templates
  COMPONENT console)
# The firewall's own logos and favicon, served at /brand.
install(DIRECTORY adapters/ui/assets/
  DESTINATION ${CMAKE_INSTALL_DATADIR}/einheit-ui/brand
  COMPONENT console)
install(FILES ${CMAKE_BINARY_DIR}/fwl-vocab.json
  DESTINATION ${CMAKE_INSTALL_DATADIR}/einheit-ui/brand
  COMPONENT console)

# ----- appliance: f-appliance ------------------------------------------------
install(PROGRAMS deploy/f_install.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-install COMPONENT appliance)
install(PROGRAMS deploy/f_update.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-update COMPONENT appliance)
install(PROGRAMS deploy/f_backup.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-backup COMPONENT appliance)
install(PROGRAMS deploy/f_history.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-history COMPONENT appliance)
install(PROGRAMS deploy/firstboot/firstboot.py
  DESTINATION ${F_SHARE} COMPONENT appliance)
install(FILES
  deploy/firstboot/f-provision.yaml.example
  deploy/manifest.yaml
  DESTINATION ${F_SHARE}
  COMPONENT appliance
)
install(FILES
  deploy/systemd/f-firstboot.service
  deploy/systemd/f-update.service
  deploy/systemd/f-backup@.service
  deploy/systemd/f-backup.timer
  deploy/systemd/f-backup-change.path
  deploy/systemd/f-backup-schedule.service
  deploy/systemd/f-history.service
  deploy/systemd/f-history.path
  deploy/systemd/f-history-push.service
  deploy/systemd/f-history-push.timer
  DESTINATION ${F_UNIT_DIR}
  COMPONENT appliance
)
# The key f's APT repository is signed with, when this tree has it
# (deploy/apt/einheit-archive-keyring.asc, the public half of the
# site's repository key). f-update pins the source to it. A build
# without it carries no key, and `update check` says so.
set(F_APT_KEY "${PROJECT_SOURCE_DIR}/deploy/apt/einheit-archive-keyring.asc"
  CACHE FILEPATH "Public key of f's APT repository, installed if present")
if(EXISTS "${F_APT_KEY}")
  install(FILES "${F_APT_KEY}" DESTINATION share/keyrings
    RENAME einheit-archive-keyring.asc COMPONENT appliance)
else()
  message(STATUS "No APT repository key at ${F_APT_KEY}: the package "
    "carries none, and the box cannot verify an update")
endif()

# ----- kubernetes: f-kubernetes ----------------------------------------------
install(TARGETS f-cni
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  COMPONENT kubernetes
)
# The Kubernetes node agent: its launcher (deploy/f_agent_launcher.py)
# runs the f_agent package of f-cli and the compiler of the core.
install(PROGRAMS deploy/f_agent_launcher.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME f-agent COMPONENT kubernetes)
# kubectl f, the cluster CLI (kubectl-f/). Its VERSION, f-cni.yaml and
# configspec.py are links into the repository and would dangle on a
# box, so the files they point at are installed in their place.
install(PROGRAMS deploy/kubectl_f_launcher.py
  DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME kubectl-f COMPONENT kubernetes)
install(DIRECTORY kubectl-f/kubectl_f/
  DESTINATION lib/f/python/kubectl_f
  COMPONENT kubernetes
  PATTERN "__pycache__" EXCLUDE
  PATTERN "*.pyc" EXCLUDE
  PATTERN "VERSION" EXCLUDE
  PATTERN "f-cni.yaml" EXCLUDE
  PATTERN "configspec.py" EXCLUDE
)
install(FILES VERSION deploy/k8s/f-cni.yaml agent/f_agent/configspec.py
  DESTINATION lib/f/python/kubectl_f COMPONENT kubernetes)
endif()

include(cmake/package.cmake)

# ============================================================================
# Tests
# ============================================================================
if(F_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
  include(CTest)
endif()

# libFuzzer targets for f-l7's parsers and reassembler, under ASan and
# UBSan (tests/fuzz/README.md). Clang only; never part of a package.
option(F_FUZZ "Build f-l7's libFuzzer targets (clang)" OFF)
if(F_FUZZ)
  add_subdirectory(tests/fuzz)
endif()
