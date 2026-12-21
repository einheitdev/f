"""The units' half of the control socket's access.

fd grants /run/f/control.sock to a group, f-confd does the same for its
own, and the dashboard's unit joins that group. Each half is one line
in a unit file, and each was missing at some point with nothing to say
so: the dashboard ran as www-data against a 0600 root socket, and fd
had no capability to hand a socket to a group at all.
"""

import pathlib
import re

import pytest

UNITS = pathlib.Path(__file__).resolve().parents[1] / "systemd"

def _values(unit, key):
  """Every word given to `key=` in a unit, continuations joined."""
  text = (UNITS / unit).read_text(encoding="utf-8")
  text = re.sub(r"\\\n\s*", " ", text)
  words = []
  for line in re.findall(rf"^{key}=(.*)$", text, re.MULTILINE):
    words.extend(line.split())
  return words

def test_the_dashboard_joins_the_control_group_and_is_still_www_data():
  """The group is on the unit; the account stays unprivileged."""
  assert _values("einheit-f-ui.service", "SupplementaryGroups") == [
    "f-control"]
  assert _values("einheit-f-ui.service", "User") == ["www-data"]
  assert _values("einheit-f-ui.service", "Group") == ["www-data"]
  assert _values("einheit-f-ui.service", "CapabilityBoundingSet") == [
    "CAP_NET_BIND_SERVICE"]

@pytest.mark.parametrize("unit", ["fd.service", "f-confd.service"])
@pytest.mark.parametrize("key", ["CapabilityBoundingSet",
                                 "AmbientCapabilities"])
def test_a_daemon_that_grants_its_socket_can_chown_it(unit, key):
  """root without CAP_CHOWN may not give a file to a group it is not in.

  Under a bounding set without it, fd's chown of control.sock failed
  with EPERM: a named `control_group` refused the start, and the
  default group could never be applied.
  """
  assert "CAP_CHOWN" in _values(unit, key)

def test_fd_gained_nothing_else():
  """The set is the four the datapath needs, the one for chown, and
  CAP_NET_RAW for the raw sockets fwd makes for f-l7."""
  assert sorted(_values("fd.service", "CapabilityBoundingSet")) == [
    "CAP_BPF", "CAP_CHOWN", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_PERFMON",
    "CAP_SYS_RESOURCE"]
  assert (_values("fd.service", "CapabilityBoundingSet") ==
          _values("fd.service", "AmbientCapabilities"))

@pytest.mark.parametrize("unit", ["fd.service", "f-confd.service"])
def test_no_daemon_unit_joins_a_group(unit):
  """A missing group must never be able to stop the datapath.

  `SupplementaryGroups=` on a unit whose group does not exist is
  status 216 before exec. That is acceptable for a web page and not
  for fd or for the daemon holding the revert timer, which is why
  they chown instead of joining.
  """
  assert _values(unit, "SupplementaryGroups") == []

@pytest.mark.parametrize("unit", sorted(
    p.name for p in UNITS.glob("*.service")
    if "\nDynamicUser=yes\n" in p.read_text(encoding="utf-8")))
def test_a_dynamic_user_has_no_static_groups_name(unit):
  """systemd names a dynamic user after its unit unless `User=` does,
  and refuses to start one whose name is a static group's without a
  user (status 217/USER). f-l7.service beside the group `f-l7` never
  started on an installed box.
  """
  groups = {line.split()[1] for line in
            (UNITS.parent / "sysusers" / "f.conf").read_text(
              encoding="utf-8").splitlines() if line.startswith("g ")}
  user = _values(unit, "User") or [unit.removesuffix(".service")]
  assert user[0] not in groups
