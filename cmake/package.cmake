# The .deb, and a tarball of the same tree, from the install rules in
# CMakeLists.txt.
#
#   cmake --preset release && cmake --build --preset release
#   cpack --config build-release/CPackConfig.cmake
#
# Only COMPONENT f is packaged. The frameworks are added with
# add_subdirectory, so their install rules (headers, archives, the
# einheit-ui binary's templates under its own name) are part of the
# build's install too; none of that is part of a firewall.

set(CPACK_PACKAGE_NAME "f-firewall")
set(CPACK_PACKAGE_VENDOR "Einheit Networks")
# The Maintainer field: who a user of the .deb reports a problem to.
set(F_PACKAGE_MAINTAINER "Karl Ruskowski <khruskowski@gmail.com>"
  CACHE STRING "Maintainer field of the .deb")
set(CPACK_PACKAGE_CONTACT "${F_PACKAGE_MAINTAINER}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
  "eBPF/XDP firewall: daemon, policy compiler, CLI and dashboard")
# X.Y.Z-dev as X.Y.Z~dev: dpkg orders it before the X.Y.Z release.
string(REPLACE "-" "~" CPACK_PACKAGE_VERSION "${F_VERSION}")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/einheitdev/f")
set(CPACK_RESOURCE_FILE_README ${PROJECT_SOURCE_DIR}/README.md)
set(CPACK_GENERATOR "DEB;TGZ")
set(CPACK_SOURCE_GENERATOR "")
# A package installs to /usr, always: the units run /usr/bin, and the
# postinst reads /usr/share/f. A build configured for another prefix
# has that prefix compiled into einheit-f-ui's search paths, so its
# package would not be the same software; it is refused a .deb.
set(CPACK_PACKAGING_INSTALL_PREFIX /usr)
if(NOT CMAKE_INSTALL_PREFIX STREQUAL "/usr")
  message(STATUS
    "CMAKE_INSTALL_PREFIX is ${CMAKE_INSTALL_PREFIX}, not /usr: "
    "`cpack` will refuse to build a .deb from this tree. Use the "
    "release preset.")
  set(CPACK_PRE_BUILD_SCRIPTS
    ${PROJECT_SOURCE_DIR}/cmake/package_refuse.cmake)
endif()
set(CPACK_STRIP_FILES ON)
# /etc/f, /var/lib/f and /var/log/f are absolute install destinations.
# Without DESTDIR the tarball generator installs them into the real
# /etc of the machine running cpack: an error as a user, and, as root
# in a container, a silent write outside the package.
set(CPACK_SET_DESTDIR ON)

# Package only COMPONENT f, as one package rather than one per
# component.
set(CPACK_INSTALL_CMAKE_PROJECTS
  "${CMAKE_BINARY_DIR};${PROJECT_NAME};f;/")
set(CPACK_COMPONENTS_ALL f)
set(CPACK_DEB_COMPONENT_INSTALL OFF)
set(CPACK_ARCHIVE_COMPONENT_INSTALL OFF)

# A version a package manager can order: 0.1.0-1. The revision is the
# packaging's own and is bumped only by a packaging change.
set(F_DEB_REVISION 1 CACHE STRING "Debian revision of the package")
set(CPACK_DEBIAN_PACKAGE_RELEASE ${F_DEB_REVISION})
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SECTION net)
set(CPACK_DEBIAN_PACKAGE_PRIORITY optional)

# Shared libraries are worked out from the binaries by dpkg-shlibdeps,
# so the list cannot drift from what was linked. The rest is what the
# binaries call or read at runtime, which no tool can see:
#
#   python3-*      fwl's dependencies; deploy/fwl_launcher.py
#   clang, llvm    fwl turns BPF C into the .bpf.o fd loads. Without
#                  clang a compile "succeeds" with no objects in it.
#   libbpf-dev     <bpf/bpf_helpers.h>, which every emitted program
#                  includes and libbpf1 does not ship
#   systemd        networkd units, the service units, networkctl
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_DEPENDS
  "python3 (>= 3.11), python3-lark (>= 1.1), python3-click (>= 8.0), \
python3-yaml, clang, llvm, libbpf-dev, systemd")
# dnsmasq and chrony only when a zone binds dhcp, dns or ntp; `f-install
# verify` says so. An editor because `edit` has nothing to run without one.
# ieee-data for the maker of a network card on Traffic, Leases, read from
# disk (the console fetches nothing); without it the column is empty.
# The programs Network, Diagnostics runs (adapters/fw/tool_plans.h): a
# box without one says which package holds it and offers the rest.
# git for the configuration's history (f-history) and openssh-client for
# its push; without them the history says so and records nothing.
# Not mtr-tiny: its prober needs a capability the console's unit may
# not use, so f ships f-probe instead.
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS
  "dnsmasq, chrony, nano | editor, ieee-data, \
iputils-ping, iputils-tracepath, bind9-dnsutils, nmap, curl, git, \
openssh-client, rsyslog, rsyslog-gnutls, logrotate")
set(CPACK_DEBIAN_PACKAGE_SUGGESTS "bpftool")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
  ${PROJECT_SOURCE_DIR}/deploy/debian/postinst
  ${PROJECT_SOURCE_DIR}/deploy/debian/postrm)
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)

include(CPack)
