# The core's dependencies from the system, for F_CORE_ONLY: nothing is
# fetched. These are the targets cmake/deps.cmake fetches for the whole
# build, found instead in the Debian packages named beside each
# (packaging/debian-core/debian/control lists them as Build-Depends).
#
# FETCHCONTENT_FULLY_DISCONNECTED would not be enough on its own: it
# stops a download, not a declaration, and a missing dependency must be
# a configure error that names the package, not an empty source tree.

# libspdlog-dev. Debian's spdlog is shared and built against libfmt;
# its config file says so to whoever links it.
find_package(spdlog REQUIRED)
# nlohmann-json3-dev
find_package(nlohmann_json 3.11 REQUIRED)
# libcli11-dev
find_package(CLI11 2.3 REQUIRED)
if(NOT TARGET CLI11::CLI11 AND TARGET CLI11)
  add_library(CLI11::CLI11 ALIAS CLI11)
endif()
# libyaml-cpp-dev
find_package(yaml-cpp REQUIRED)
# libssl-dev: libcrypto, for f-l7's QUIC Initial reader (AES, HMAC).
find_package(OpenSSL REQUIRED)

# cppzmq-dev and libzmq3-dev: the same fallback as the fetched build,
# for a cppzmq without a CMake config.
find_package(cppzmq QUIET)
if(NOT TARGET cppzmq)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(ZMQ REQUIRED libzmq)
  find_path(CPPZMQ_INCLUDE zmq.hpp REQUIRED)
  add_library(cppzmq INTERFACE)
  target_include_directories(cppzmq INTERFACE ${CPPZMQ_INCLUDE}
    ${ZMQ_INCLUDE_DIRS})
  target_link_libraries(cppzmq INTERFACE ${ZMQ_LIBRARIES})
endif()

# googletest and libgmock-dev, for the test suite only.
if(F_BUILD_TESTS)
  find_package(GTest REQUIRED)
endif()
