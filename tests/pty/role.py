"""Whether this run holds the role the PTY suites need, and what to do
when it does not.

Every suite here drives verbs that want an operator or an admin
(`configure`, `edit`, `set ui user`, `apply system`). The framework
takes the caller's role from the OS: root, or membership of `f-admin` /
`f-operator`. The driver's `EINHEIT_ROLE=admin` can only LOWER a role
since the framework stopped believing what a caller says about itself,
so as an ordinary user every one of those verbs is refused with
"requires admin role" and dozens of cases fail for one reason that no
single failure names. That reason is said here once, and the run is
reported as skipped.
"""
import grp
import os
import sys

# What CTest is told means "skipped" (tests/CMakeLists.txt).
SKIP = 77
ADMIN_GROUP = "f-admin"

def holds_admin():
  """True for root, or a member of the admin group."""
  if os.geteuid() == 0:
    return True
  try:
    gid = grp.getgrnam(ADMIN_GROUP).gr_gid
  except KeyError:
    return False
  return gid in os.getgroups() or gid == os.getegid()

def require_admin(suite):
  """Exit as skipped, with the reason, unless this run is an admin's."""
  if holds_admin():
    return
  sys.stderr.write(
      f"{suite}: skipped. These cases drive verbs that need the admin "
      "role, which einheit-f takes from the OS (root, or group "
      f"{ADMIN_GROUP}); EINHEIT_ROLE cannot raise it. Run them as root "
      "in a container, which also keeps them off this machine:\n"
      "  python3 tests/cli/clibox.py up && "
      "python3 tests/cli/clibox.py pty\n")
  sys.exit(SKIP)
