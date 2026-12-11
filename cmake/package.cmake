# The .debs, one per install component (cmake/package_names.cmake), and
# a tarball of the whole tree, from the install rules in CMakeLists.txt.
#
#   cmake --preset release && cmake --build --preset release
#   cpack --config build-release/CPackConfig.cmake
#
# Only f's own components are packaged. The frameworks are added with
# add_subdirectory, so their install rules (headers, archives, the
# einheit-ui binary's templates under its own name) are part of the
# build's install too; none of that is part of a firewall.
#
# A build with F_CORE_ONLY packages f-firewall-core alone. Debian's own
# f-firewall-core is not built here but from packaging/debian-core, with
# the same contents and the same name, so that either satisfies the
# Depends of einheit's packages.

include(cmake/package_names.cmake)

set(CPACK_PACKAGE_NAME "${F_PACKAGE_META}")
set(CPACK_PACKAGE_VENDOR "Einheit Networks")
set(CPACK_PACKAGE_CONTACT "${F_PACKAGE_MAINTAINER}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
  "eBPF/XDP firewall: daemon, policy compiler, CLI and dashboard")
set(CPACK_PACKAGE_VERSION "${F_DEB_UPSTREAM}")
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
# 0755 for the directories CPack makes itself, as for the install's.
set(CPACK_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
  ${CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS})
# /etc/f, /var/lib/f and /var/log/f are absolute install destinations.
# Without DESTDIR the tarball generator installs them into the real
# /etc of the machine running cpack: an error as a user, and, as root
# in a container, a silent write outside the package.
set(CPACK_SET_DESTDIR ON)

# One .deb per component; one tarball of them all.
set(CPACK_COMPONENTS_ALL ${F_PACKAGE_COMPONENTS})
set(CPACK_DEB_COMPONENT_INSTALL ON)
set(CPACK_ARCHIVE_COMPONENT_INSTALL OFF)

set(CPACK_DEBIAN_PACKAGE_RELEASE ${F_DEB_REVISION})
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SECTION net)
set(CPACK_DEBIAN_PACKAGE_PRIORITY optional)
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)
# Shared libraries are worked out from the binaries by dpkg-shlibdeps,
# so the list cannot drift from what was linked. The rest is what the
# programs call or read at runtime, which no tool can see.
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)

# Every package but the metapackage holds files f-firewall held before
# F_SPLIT_VERSION, and takes them over from it.
set(F_TAKES_OVER "${F_PACKAGE_META} (<< ${F_SPLIT_VERSION})")

# f_package(<component> SUMMARY <text> DESCRIPTION <text>
#           [DEPENDS <text>] [RECOMMENDS <text>] [SUGGESTS <text>]
#           [SCRIPTS <file>...] [TAKES_OVER])
#
# The control fields of one component's package.
function(f_package component)
  cmake_parse_arguments(P "TAKES_OVER"
    "SUMMARY;DESCRIPTION;DEPENDS;RECOMMENDS;SUGGESTS" "SCRIPTS" ${ARGN})
  string(TOUPPER "${component}" c)
  set(CPACK_DEBIAN_${c}_PACKAGE_NAME "${F_PACKAGE_${c}}" PARENT_SCOPE)
  set(CPACK_DEBIAN_${c}_FILE_NAME DEB-DEFAULT PARENT_SCOPE)
  set(CPACK_DEBIAN_${c}_DESCRIPTION
    "${P_SUMMARY}\n${P_DESCRIPTION}" PARENT_SCOPE)
  set(CPACK_DEBIAN_${c}_PACKAGE_DEPENDS "${P_DEPENDS}" PARENT_SCOPE)
  set(CPACK_DEBIAN_${c}_PACKAGE_RECOMMENDS "${P_RECOMMENDS}" PARENT_SCOPE)
  set(CPACK_DEBIAN_${c}_PACKAGE_SUGGESTS "${P_SUGGESTS}" PARENT_SCOPE)
  set(CPACK_DEBIAN_${c}_PACKAGE_CONTROL_EXTRA "${P_SCRIPTS}" PARENT_SCOPE)
  if(P_TAKES_OVER)
    set(CPACK_DEBIAN_${c}_PACKAGE_REPLACES "${F_TAKES_OVER}" PARENT_SCOPE)
    set(CPACK_DEBIAN_${c}_PACKAGE_BREAKS "${F_TAKES_OVER}" PARENT_SCOPE)
  endif()
endfunction()

set(F_SCRIPTS ${PROJECT_SOURCE_DIR}/deploy/debian)

# The core: what fwd, fctl and fwl need and nothing else.
#
#   python3-*      fwl's dependencies; deploy/fwl_launcher.py
#   clang          fwl turns BPF C into the .bpf.o fwd loads. Without
#                  clang a compile "succeeds" with no objects in it.
#   libbpf-dev     <bpf/bpf_helpers.h>, which every emitted program
#                  includes and libbpf1 does not ship
f_package(core TAKES_OVER
  SUMMARY "eBPF/XDP firewall: the daemon fwd, fctl and the compiler fwl"
  DESCRIPTION " f is a stateful firewall whose policy is compiled to eBPF and\n\
 attached with XDP and tc. This package is the firewall alone: fwd, the\n\
 daemon (run as fd.service), fctl to control it, and fwl, the compiler\n\
 that turns a policy into the programs fwd loads."
  DEPENDS "python3 (>= 3.11), python3-lark (>= 1.1), \
python3-click (>= 8.0), python3-yaml, clang, libbpf-dev"
  SUGGESTS "bpftool"
  SCRIPTS ${F_SCRIPTS}/core/postinst ${F_SCRIPTS}/core/postrm)

# dnsmasq and chrony only when a zone binds dhcp, dns or ntp; `f-install
# verify` says so. rsyslog and logrotate for the box's own log files and
# their forwarding. The editors are only suggested: `edit` runs the one
# the system configuration names (`set editor`, f/sysconfig/editors.h),
# and when it is not installed says which package has it.
f_package(cli TAKES_OVER
  SUMMARY "f: the appliance CLI einheit-f and its configuration daemon"
  DESCRIPTION " einheit-f, the shell of an f appliance; f-confd, which applies\n\
 the system configuration with a confirm window; and the services it\n\
 configures: dnsmasq, chrony, sshd and rsyslog drop-ins, f-metrics and\n\
 f-events."
  DEPENDS "${F_CORE_RELATION}, python3 (>= 3.11), python3-yaml, systemd"
  RECOMMENDS "dnsmasq, chrony, rsyslog, rsyslog-gnutls, logrotate"
  SUGGESTS "vim | neovim | nano | emacs-nox"
  SCRIPTS ${F_SCRIPTS}/cli/postinst ${F_SCRIPTS}/cli/postrm)

# ieee-data for the maker of a network card on Traffic, Leases, read
# from disk (the console fetches nothing); without it the column is
# empty. The programs Network, Diagnostics runs (adapters/fw/
# tool_plans.h): a box without one says which package holds it and
# offers the rest. Not mtr-tiny: its prober needs a capability the
# console's unit may not use, so f ships f-probe instead.
f_package(console TAKES_OVER
  SUMMARY "f: the web console"
  DESCRIPTION " einheit-f-ui, the web console of an f appliance, and\n\
 f-terminal, the CLI on a terminal in the browser."
  DEPENDS "${F_PACKAGE_CLI} (= ${F_DEB_VERSION})"
  RECOMMENDS "ieee-data, iputils-ping, iputils-tracepath, bind9-dnsutils, \
nmap, curl"
  SCRIPTS ${F_SCRIPTS}/console/postinst ${F_SCRIPTS}/console/postrm)

# git for the configuration's history (f-history) and openssh-client
# for its push; without them the history says so and records nothing.
f_package(appliance TAKES_OVER
  SUMMARY "f: firstboot, updates, backups and history of an appliance"
  DESCRIPTION " What makes a Debian machine with f an appliance: firstboot,\n\
 the updates with a confirm window (f-update), backups of the\n\
 configuration and its history in git."
  DEPENDS "${F_PACKAGE_CONSOLE} (= ${F_DEB_VERSION}), python3 (>= 3.11), \
python3-yaml"
  RECOMMENDS "git, openssh-client"
  SCRIPTS ${F_SCRIPTS}/appliance/postinst ${F_SCRIPTS}/appliance/postrm)

f_package(kubernetes TAKES_OVER
  SUMMARY "f: the Kubernetes CNI plugin, its node agent and kubectl f"
  DESCRIPTION " f-cni, f-agent and kubectl-f, for f as the network of a\n\
 Kubernetes cluster. The cluster's own install is the Helm chart; this\n\
 package is for a node or a workstation that runs them from Debian."
  DEPENDS "${F_CORE_RELATION}, ${F_PACKAGE_CLI} (= ${F_DEB_VERSION})"
  SCRIPTS ${F_SCRIPTS}/kubernetes/postrm)

# What f-firewall was until 0.17: everything. A box that had it
# upgrades to all of the packages above.
f_package(meta
  SUMMARY "eBPF/XDP firewall appliance (metapackage)"
  DESCRIPTION " Everything of f: the firewall (f-firewall-core), the CLI, the\n\
 web console, the appliance's own services and the Kubernetes\n\
 integration."
  DEPENDS "${F_CORE_RELATION}, \
${F_PACKAGE_CLI} (= ${F_DEB_VERSION}), \
${F_PACKAGE_CONSOLE} (= ${F_DEB_VERSION}), \
${F_PACKAGE_APPLIANCE} (= ${F_DEB_VERSION}), \
${F_PACKAGE_KUBERNETES} (= ${F_DEB_VERSION})")

# f-firewall-core's own package, when it is the only one: the same
# fields under the non-component variables CPack reads then.
if(F_CORE_ONLY)
  set(CPACK_DEB_COMPONENT_INSTALL OFF)
  set(CPACK_PACKAGE_NAME "${F_PACKAGE_CORE}")
  set(CPACK_INSTALL_CMAKE_PROJECTS
    "${CMAKE_BINARY_DIR};${PROJECT_NAME};core;/")
  set(CPACK_DEBIAN_PACKAGE_DESCRIPTION "${CPACK_DEBIAN_CORE_DESCRIPTION}")
  set(CPACK_DEBIAN_PACKAGE_DEPENDS "${CPACK_DEBIAN_CORE_PACKAGE_DEPENDS}")
  set(CPACK_DEBIAN_PACKAGE_SUGGESTS "${CPACK_DEBIAN_CORE_PACKAGE_SUGGESTS}")
  set(CPACK_DEBIAN_PACKAGE_REPLACES "${F_TAKES_OVER}")
  set(CPACK_DEBIAN_PACKAGE_BREAKS "${F_TAKES_OVER}")
  set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CPACK_DEBIAN_CORE_PACKAGE_CONTROL_EXTRA}")
endif()

include(CPack)
