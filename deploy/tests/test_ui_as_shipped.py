"""The browser tests' console is held as the packaged unit holds it.

`tests/ui/shipped.py` starts the test consoles from
`deploy/systemd/einheit-f-ui.service`. These tests hold the two
together: a restriction the unit has is reproduced or is named as one
only systemd can apply, and the launcher really says what the unit
says. They also hold the unit to what the console now relies on: a
state directory of its own and no write access to /etc/f.
"""

import pathlib
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "ui"))

import shipped  # noqa: E402  pylint: disable=wrong-import-position

UNIT = REPO / "deploy" / "systemd" / "einheit-f-ui.service"

@pytest.fixture(name="service")
def _service():
  return shipped.parse_unit(UNIT.read_text())

def test_every_directive_of_the_unit_is_accounted_for(service):
  assert shipped.unaccounted(service) == []

def test_a_new_restriction_fails_until_somebody_decides(service):
  service = dict(service)
  service["ProtectClock"] = ["yes"]
  assert shipped.unaccounted(service) == ["ProtectClock"]

def test_the_three_lists_do_not_overlap():
  a = set(shipped.REPRODUCED)
  b = set(shipped.NOT_WITHOUT_SYSTEMD)
  c = set(shipped.NOT_A_RESTRICTION)
  assert not a & b and not a & c and not b & c

def test_what_only_systemd_applies_is_a_short_list_with_reasons():
  # Each one is a system call filter. Anything else belongs in
  # REPRODUCED: a file system or identity restriction left out here is
  # exactly the gap this module exists to close.
  assert set(shipped.NOT_WITHOUT_SYSTEMD) == {
      "ProtectKernelModules", "RestrictSUIDSGID", "LockPersonality"}
  assert all(len(why) > 10 for why in shipped.NOT_WITHOUT_SYSTEMD.values())

def test_the_unit_runs_as_www_data_with_the_control_group_only(service):
  held = shipped.restrictions(service)
  assert held["user"] == "www-data"
  assert held["group"] == "www-data"
  assert held["groups"] == ["f-control"]
  assert held["no_new_privs"] is True
  assert held["bounding"] == ["net_bind_service"]
  assert held["ambient"] == ["net_bind_service"]

def test_the_unit_writes_its_state_directory_and_nothing_else(service):
  held = shipped.restrictions(service)
  assert held["protect_system"] == "strict"
  assert held["state_dirs"] == ["/var/lib/f/ui"]
  assert held["state_mode"] == "0750"
  # The console hands fd and f-confd the text; they write /etc/f.
  assert "ReadWritePaths" not in service
  assert "BindPaths" not in service
  assert held["private_tmp"] is True
  assert held["protect_home"] is True

def test_the_state_directory_is_where_the_binary_keeps_its_state():
  header = (REPO / "adapters/ui/include/adapters/fw/ui_adapter.h")
  assert 'std::string state_dir = "/var/lib/f/ui";' in header.read_text()

def test_setpriv_is_told_everything_the_unit_says(service):
  argv = shipped.setpriv_argv(shipped.restrictions(service))
  text = " ".join(argv)
  assert "--reuid www-data --regid www-data" in text
  assert "--groups f-control" in text
  assert "--bounding-set -all,+net_bind_service" in text
  assert "--ambient-caps -all,+net_bind_service" in text
  assert "--inh-caps -all,+net_bind_service" in text
  assert "--no-new-privs" in argv

def test_the_launcher_makes_the_file_system_read_only_first(service):
  held = shipped.restrictions(service)
  script = shipped.launcher(held, ["/usr/bin/einheit-f-ui", "--port", "443"],
                            "/var/log/x.log", "/run/x.pid")
  assert "unshare --mount --propagation private" in script
  # In order: the state directory is its own mount, then the rest goes
  # read-only, then privileges are dropped, then the console starts.
  bind = script.index("mount --bind /var/lib/f/ui /var/lib/f/ui")
  ro = script.index("remount,bind,ro")
  drop = script.index("exec setpriv")
  assert bind < ro < drop
  assert "tmpfs /tmp" in script and "tmpfs /var/tmp" in script
  assert "tmpfs /home" in script
  assert script.rstrip().endswith("echo $! > /run/x.pid")
  # Nothing of /etc is left writable.
  assert "/etc" not in script.split("exec setpriv")[0]

def test_an_extra_state_directory_is_a_second_writable_place(service):
  held = shipped.restrictions(service)
  script = shipped.launcher(held, ["x"], "/l", "/p",
                            extra_state=["/var/lib/f/ui-lan"])
  assert "mount --bind /var/lib/f/ui-lan /var/lib/f/ui-lan" in script
  assert "chown -R www-data:www-data /var/lib/f/ui-lan" in script

def test_a_unit_without_groups_clears_them():
  held = shipped.restrictions(shipped.parse_unit(
      "[Service]\nUser=www-data\nGroup=www-data\nProtectSystem=strict\n"))
  assert "--clear-groups" in shipped.setpriv_argv(held)

def test_a_looser_protect_system_is_refused():
  with pytest.raises(ValueError):
    shipped.restrictions(shipped.parse_unit(
        "[Service]\nProtectSystem=full\n"))

def test_continuation_lines_are_one_value():
  service = shipped.parse_unit(
      "[Unit]\nAfter=x\n[Service]\nExecStart=/usr/bin/a \\\n  --b \\\n  --c\n"
      "# comment\nUser=u\n[Install]\nWantedBy=m\n")
  assert service == {"ExecStart": ["/usr/bin/a --b --c"], "User": ["u"]}

def test_the_dev_box_runs_the_console_as_shipped_by_default():
  devbox = (REPO / "tests/ui/devbox.py").read_text()
  assert 'default="shipped"' in devbox
  assert "AS_SHIPPED = True" in devbox

def test_the_daemons_may_write_what_the_console_hands_them():
  # The console writes nothing under /etc/f; the two daemons it hands
  # the text to must be able to, under ProtectSystem=strict.
  for unit in ("fd.service", "f-confd.service"):
    service = shipped.parse_unit(
        (REPO / "deploy" / "systemd" / unit).read_text())
    assert service["ProtectSystem"] == ["strict"]
    writable = " ".join(service["ReadWritePaths"]).split()
    assert "/etc/f" in writable, unit
