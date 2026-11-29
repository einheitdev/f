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

project(f
  LANGUAGES C CXX
  DESCRIPTION "eBPF firewall"
  VERSION 0.1.0
)

# Build identity, regenerated on every build. See
# cmake/StampVersion.cmake for why this is not a configure_file.
set(F_VERSION_HEADER ${CMAKE_BINARY_DIR}/generated/f/version.h)
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/generated/f)
add_custom_target(f-version ALL
  COMMAND ${CMAKE_COMMAND}
          -DSRC_DIR=${CMAKE_SOURCE_DIR}
          -DOUT_FILE=${F_VERSION_HEADER}
          -DPROJ_VERSION=${PROJECT_VERSION}
          -DBUILD_TYPE=$<CONFIG>
          -P ${CMAKE_SOURCE_DIR}/cmake/StampVersion.cmake
  BYPRODUCTS ${F_VERSION_HEADER}
  COMMENT "Stamping build identity")
include_directories(${CMAKE_BINARY_DIR}/generated)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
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
# FetchContent dependencies + BPF compile rules
# ============================================================================
include("cmake/deps.cmake")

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
  src/sysconfig/backup.cc
  src/sysconfig/dnsmasq.cc
  src/sysconfig/edit.cc
  src/sysconfig/ipv6.cc
  src/sysconfig/model.cc
  src/sysconfig/net.cc
  src/sysconfig/networkd.cc
  src/sysconfig/observe.cc
  src/sysconfig/parse.cc
  src/sysconfig/service_status.cc
  src/sysconfig/service_units.cc
  src/sysconfig/sysctl.cc
  src/sysconfig/storage.cc
  src/sysconfig/validate.cc
)

target_include_directories(libf-sysconfig PUBLIC
  ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(libf-sysconfig PUBLIC
  libf-sha256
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
# Engine library (BPF + ZMQ, no HTTP)
# ============================================================================
add_library(libf-engine STATIC
  src/bpf_loader.cc
  src/bundle_guard.cc
  src/bundle_verify.cc
  src/config.cc
  src/engine.cc
  src/health.cc
  src/reload.cc
  src/components.cc
  src/egress_mgr.cc
  src/nat_mgr.cc
  src/neigh_mgr.cc
  src/route_mgr.cc
  src/tc_egress.cc
  src/watcher.cc
)

target_include_directories(libf-engine PUBLIC
  ${PROJECT_SOURCE_DIR}/include
  ${BPF_INCLUDE_DIR}
)

target_link_libraries(libf-engine PUBLIC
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
# einheit-cli framework (sibling repo)
# ============================================================================
set(EINHEIT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(EINHEIT_BUILD_ADAPTERS OFF CACHE BOOL "" FORCE)
add_subdirectory(
  ${CMAKE_CURRENT_SOURCE_DIR}/../cli
  ${CMAKE_BINARY_DIR}/_deps/einheit-cli
  EXCLUDE_FROM_ALL
)

# ============================================================================
# einheit-ui framework (sibling repo)
# ============================================================================
set(EINHEIT_UI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(EINHEIT_UI_BUILD_ADAPTERS OFF CACHE BOOL "" FORCE)
set(EINHEIT_UI_BUILD_BINARY OFF CACHE BOOL "" FORCE)
add_subdirectory(
  ${CMAKE_CURRENT_SOURCE_DIR}/../ui
  ${CMAKE_BINARY_DIR}/_deps/einheit-ui
  EXCLUDE_FROM_ALL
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
  libf-sysconfig
  libf-counters
  einheit_cli
  cppzmq
)

# ============================================================================
# f-confd — configuration daemon (owns the anti-lockout revert timer)
# ============================================================================
add_executable(f-confd cmd/f_confd.cc)
target_link_libraries(f-confd PRIVATE
  libf-confd CLI11::CLI11 spdlog::spdlog)

# ============================================================================
# fd — BPF engine daemon
# ============================================================================
add_executable(fd cmd/fd.cc)
target_link_libraries(fd PRIVATE
  libf-engine CLI11::CLI11 yaml-cpp::yaml-cpp)

# ============================================================================
# f-sysconf — system configuration model tool
# ============================================================================
add_executable(f-sysconf cmd/f_sysconf.cc)
target_link_libraries(f-sysconf PRIVATE
  libf-sysconfig CLI11::CLI11)

# ============================================================================
# fctl — engine control CLI
# ============================================================================
add_executable(fctl cmd/fctl.cc)
target_include_directories(fctl PRIVATE
  ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(fctl PRIVATE
  libf-engine CLI11::CLI11)

# ============================================================================
# f CLI adapter
# ============================================================================
add_subdirectory(adapters/cli)

# ============================================================================
# f UI adapter
# ============================================================================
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
  EINHEIT_UI_TEMPLATES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../ui/templates"
  EINHEIT_UI_ASSETS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../ui/assets"
)

# ============================================================================
# Install rules
#
# `deploy/manifest.yaml` is the authority on what a box needs; these
# rules are the convenience path for a native build on a development
# machine, and `deploy/tests/test_manifest_covers_build.py` fails if the
# two ever disagree about which binaries ship. For a cross build or a
# real appliance, use the manifest:
#
#   deploy/f_install.py stage --build-dir build-aarch64 --root <rootfs>
#   deploy/f_install.py verify
# ============================================================================
install(TARGETS fd fctl f-sysconf f-confd einheit-f einheit-f-ui
  RUNTIME DESTINATION bin
)
install(FILES deploy/fd.yaml
  DESTINATION share/f
)
install(FILES
  deploy/systemd/fd.service
  deploy/systemd/einheit-f-ui.service
  deploy/systemd/f-firstboot.service
  deploy/systemd/f-dnsmasq.service
  deploy/systemd/f-chrony.service
  deploy/systemd/f-confd.service
  DESTINATION lib/systemd/system
)
install(FILES deploy/system.yaml.example
  DESTINATION share/f
)
install(FILES deploy/firstboot/f-provision.yaml.example
  DESTINATION share/f
)
# Reference only. Deliberately NOT installed into /etc/systemd/network:
# `10-eth0.network` sorts before the model's own `10-f-eth0.network` and
# would silently win, configuring the uplink from a v0.1 example instead
# of from /etc/f/system.yaml.
install(FILES
  deploy/networkd/10-eth0.network
  deploy/networkd/20-lan.network
  DESTINATION share/f/networkd
)
install(FILES deploy/manifest.yaml
  DESTINATION share/f
)
install(PROGRAMS deploy/f_install.py
  DESTINATION bin
  RENAME f-install
)
install(PROGRAMS deploy/firstboot/firstboot.py
  DESTINATION share/f
)

# ============================================================================
# Tests
# ============================================================================
enable_testing()
add_subdirectory(tests)
include(CTest)
