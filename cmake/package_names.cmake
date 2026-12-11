# The packages f is shipped as, one per install COMPONENT, and the
# versions they name each other by. Included by the install rules (the
# documentation directory is the package's name) and by
# cmake/package.cmake.
#
#   core        f-firewall-core  fwd, fctl, fwl: the firewall alone, and
#                                the one package that is also built
#                                from its own source in Debian
#                                (packaging/debian-core)
#   cli         f-cli            einheit-f, f-confd and the system
#                                services they configure
#   console     f-console        the web console and its terminal
#   appliance   f-appliance      firstboot, updates, backups, history
#   kubernetes  f-kubernetes     the CNI plugin, its agent, kubectl f
#   meta        f-firewall       nothing but documentation: depends on
#                                all of the above, which is what a box
#                                that had the single f-firewall package
#                                of 0.16 and before upgrades to
set(F_PACKAGE_CORE f-firewall-core)
set(F_PACKAGE_CLI f-cli)
set(F_PACKAGE_CONSOLE f-console)
set(F_PACKAGE_APPLIANCE f-appliance)
set(F_PACKAGE_KUBERNETES f-kubernetes)
set(F_PACKAGE_META f-firewall)
# The Maintainer field: who a user of the .deb reports a problem to.
set(F_PACKAGE_MAINTAINER "Karl Ruskowski <khruskowski@gmail.com>"
  CACHE STRING "Maintainer field of the .debs")

# A version a package manager can order: 0.1.0-1. The revision is the
# packaging's own: 1 for each new upstream version, bumped only by a
# packaging change within one. 0.17.0~dev was built as -1 (one package)
# and -2 (the split); 0.17.0-1 orders above both, since `~dev` sorts
# before the release.
set(F_DEB_REVISION 1 CACHE STRING "Debian revision of the packages")
# X.Y.Z-dev as X.Y.Z~dev: dpkg orders it before the X.Y.Z release.
string(REPLACE "-" "~" F_DEB_UPSTREAM "${F_VERSION}")
set(F_DEB_VERSION "${F_DEB_UPSTREAM}-${F_DEB_REVISION}")

# The first version of f-firewall that is a metapackage. Every file of
# the packages above was in f-firewall before it, so each of them
# Replaces and Breaks an f-firewall older than this. A constant, not
# this build's version: it is a fact about the past.
set(F_SPLIT_VERSION "0.17.0~dev-2")

# How einheit's packages depend on the core: the same upstream version,
# any revision and any repack, whoever built it. A Debian-built
# f-firewall-core 0.17.0-1 or 0.17.0+ds-1 satisfies einheit's f-cli
# 0.17.0-1; a core of another upstream version does not, since fwd's
# control protocol and the CLI move together. `<< X.~` is the lowest
# version above every X-<revision> and X+<anything>.
set(F_CORE_RELATION
  "${F_PACKAGE_CORE} (>= ${F_DEB_UPSTREAM}), \
${F_PACKAGE_CORE} (<< ${F_DEB_UPSTREAM}.~)")
