"""The packages' postinsts: the groups, a running fd's sockets, and what
an upgrade restarts, each package its own.

The scripts are run under DPKG_ROOT against a scratch tree, with the
commands that need root (`getent`, `groupadd`, `chgrp`) replaced by
recorders on PATH. What they were asked to do is the assertion.
"""

import os
import pathlib
import re
import socket
import stat
import subprocess

import pytest

DEPLOY = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = DEPLOY / "debian"
POSTINST = SCRIPTS / "core" / "postinst"
CLI = SCRIPTS / "cli" / "postinst"
CONSOLE = SCRIPTS / "console" / "postinst"
GROUP = "f-control"

RECORDER = """#!/bin/sh
echo "$(basename "$0") $*" >> "$CALLS"
exit ${%s:-0}
"""

class Box:
  """A scratch root, with recorders for the commands that need root."""

  def __init__(self, tmp_path, has_group=False, fd_yaml=None):
    """Build the tree.

    Args:
      tmp_path: pytest's scratch directory.
      has_group: Whether `getent group` finds the control group.
      fd_yaml: An operator's /etc/f/fd.yaml, or None for a first
        install.
    """
    self.root = tmp_path / "root"
    self.calls = tmp_path / "calls"
    self.calls.write_text("")
    self.has_group = has_group
    self.bin = tmp_path / "bin"
    self.bin.mkdir()
    for name, status in (("getent", "GETENT_STATUS"),
                         ("groupadd", "GROUPADD_STATUS"),
                         ("chgrp", "CHGRP_STATUS")):
      shim = self.bin / name
      shim.write_text(RECORDER % status)
      shim.chmod(0o755)
    (self.root / "etc" / "f").mkdir(parents=True)
    (self.root / "usr" / "share" / "f").mkdir(parents=True)
    (self.root / "run" / "f").mkdir(parents=True)
    (self.root / "usr" / "share" / "f" / "fd.yaml").write_text(
      (DEPLOY / "fd.yaml").read_text())
    if fd_yaml is not None:
      (self.root / "etc" / "f" / "fd.yaml").write_text(fd_yaml)
    self._sockets = []

  def socket(self, name, mode=0o600):
    """A bound unix socket under /run/f, as a running daemon has."""
    path = self.root / "run" / "f" / name
    sock = socket.socket(socket.AF_UNIX)
    # Relative, because the scratch path is longer than sun_path.
    cwd = os.getcwd()
    os.chdir(path.parent)
    try:
      sock.bind(name)
    finally:
      os.chdir(cwd)
    self._sockets.append(sock)
    path.chmod(mode)
    return path

  def run(self, *args, script=POSTINST, **status):
    """Run a postinst (the core's by default); the completed process."""
    env = dict(os.environ, DPKG_ROOT=str(self.root),
               CALLS=str(self.calls),
               PATH=f"{self.bin}:{os.environ['PATH']}",
               GETENT_STATUS="0" if self.has_group else "2")
    env.update({k: str(v) for k, v in status.items()})
    return subprocess.run(["/bin/sh", str(script), *args], env=env,
                          capture_output=True, text=True, check=False)

  def called(self, name):
    """The recorded invocations of one command."""
    return [line for line in self.calls.read_text().splitlines()
            if line.split()[0] == name]

def _mode(path):
  return stat.S_IMODE(path.stat().st_mode)

def test_a_first_install_creates_the_group(tmp_path):
  """The core makes f-control, the socket's group; f-cli the two roles
  SSH accounts are kept in."""
  box = Box(tmp_path)
  assert box.run("configure").returncode == 0
  assert box.called("groupadd") == [f"groupadd --system {GROUP}",
                                    "groupadd --system f-l7"]
  assert box.run("configure", script=CLI).returncode == 0
  groups = [GROUP, "f-l7", "f-admin", "f-operator"]
  assert box.called("getent") == [f"getent group {g}" for g in groups]
  assert box.called("groupadd") == [f"groupadd --system {g}"
                                    for g in groups]

def test_the_role_groups_are_the_ones_sysusers_and_sshd_name():
  """postinst, sysusers and the sshd drop-in name the same two groups."""
  sysusers = (DEPLOY / "sysusers" / "f.conf").read_text()
  header = (DEPLOY.parent / "include" / "f" / "sysconfig" /
            "ssh.h").read_text()
  for group in ("f-admin", "f-operator"):
    assert f"\ng {group} - -\n" in sysusers
    assert f'"{group}"' in header
    assert group in CLI.read_text()

def test_a_group_that_exists_is_not_created_again(tmp_path):
  box = Box(tmp_path, has_group=True)
  assert box.run("configure", "0.15.1-1").returncode == 0
  assert box.called("groupadd") == []

def test_a_group_that_cannot_be_created_fails_the_install(tmp_path):
  """The dashboard's unit names the group: without it, it cannot run."""
  box = Box(tmp_path)
  assert box.run("configure", GROUPADD_STATUS=9).returncode != 0

def test_the_group_is_the_one_the_unit_and_fd_use(tmp_path):
  """Four places name it; they must all say the same thing."""
  unit = (DEPLOY / "systemd" / "einheit-f-ui.service").read_text()
  assert f"\nSupplementaryGroups={GROUP}\n" in unit
  sysusers = (DEPLOY / "sysusers" / "f.conf").read_text()
  assert f"\ng {GROUP} - -\n" in sysusers
  header = (DEPLOY.parent / "include" / "f" /
            "control_socket.h").read_text()
  assert f'kDefaultControlGroup = "{GROUP}"' in header
  assert f"\nGROUP={GROUP}\n" in POSTINST.read_text()

def test_the_template_is_installed_once_and_never_over_a_file(tmp_path):
  box = Box(tmp_path)
  box.run("configure")
  installed = box.root / "etc" / "f" / "fd.yaml"
  assert installed.read_text() == (DEPLOY / "fd.yaml").read_text()
  installed.write_text("log_level: debug\n")
  box.run("configure", "0.15.1-1")
  assert installed.read_text() == "log_level: debug\n"

def test_an_upgrade_hands_the_running_sockets_to_the_group(tmp_path):
  """The 0.15 box: fd is up, its socket is 0600 root, nobody restarts it.

  The dashboard must reach fd after the upgrade without the datapath
  being restarted, so the live sockets get what the new fd would give
  them at its next start: fwd's from the core, f-confd's from f-cli.
  """
  box = Box(tmp_path, fd_yaml="socket: ipc:///run/f/control.sock\n")
  control = box.socket("control.sock", 0o600)
  confd = box.socket("confd.sock", 0o755)
  pub = box.socket("confd.pub", 0o755)
  assert box.run("configure", "0.15.1-1").returncode == 0
  assert box.called("chgrp") == [f"chgrp {GROUP} {control}"]
  assert box.run("configure", "0.15.1-1", script=CLI).returncode == 0
  assert box.called("chgrp") == [
    f"chgrp {GROUP} {control}", f"chgrp {GROUP} {confd}",
    f"chgrp {GROUP} {pub}"]
  assert [_mode(p) for p in (control, confd, pub)] == [0o660] * 3

@pytest.mark.parametrize("line", [
  'control_group: ""', "control_group: f-admin", "control_group:",
  "control_group : f-admin"])
def test_an_operator_who_set_the_key_keeps_their_sockets(tmp_path, line):
  """Even an empty value is a decision, and it is theirs."""
  box = Box(tmp_path, fd_yaml=f"log_level: info\n{line}\n")
  control = box.socket("control.sock", 0o600)
  confd = box.socket("confd.sock", 0o600)
  assert box.run("configure", "0.15.1-1").returncode == 0
  assert box.run("configure", "0.15.1-1", script=CLI).returncode == 0
  assert box.called("chgrp") == []
  assert _mode(control) == 0o600 and _mode(confd) == 0o600

def test_a_commented_key_is_not_a_decision(tmp_path):
  """The shipped template has the key in a comment; 0.15's did too."""
  box = Box(tmp_path, fd_yaml="# control_group: f-admin\n")
  control = box.socket("control.sock", 0o600)
  box.run("configure", "0.15.1-1")
  assert _mode(control) == 0o660

def test_a_socket_that_cannot_be_handed_over_keeps_its_mode(tmp_path):
  """0660 with the old group on it would be a grant to nobody chosen."""
  box = Box(tmp_path, fd_yaml="log_level: info\n")
  control = box.socket("control.sock", 0o600)
  assert box.run("configure", "0.15.1-1", CHGRP_STATUS=1).returncode == 0
  assert _mode(control) == 0o600

def test_no_fd_running_is_not_an_error(tmp_path):
  box = Box(tmp_path)
  assert box.run("configure").returncode == 0
  assert box.called("chgrp") == []

def test_a_file_that_is_not_a_socket_is_left_alone(tmp_path):
  box = Box(tmp_path, fd_yaml="log_level: info\n")
  stray = box.root / "run" / "f" / "control.sock"
  stray.write_text("")
  stray.chmod(0o600)
  box.run("configure", "0.15.1-1")
  assert box.called("chgrp") == []
  assert _mode(stray) == 0o600

@pytest.mark.parametrize("script", [POSTINST, CLI, CONSOLE,
                                    SCRIPTS / "appliance" / "postinst"])
@pytest.mark.parametrize("action", ["abort-upgrade", "abort-remove"])
def test_other_actions_do_nothing(tmp_path, action, script):
  box = Box(tmp_path)
  assert box.run(action, script=script).returncode == 0
  assert box.calls.read_text() == ""


def test_logrotate_is_copied_once_by_the_cli(tmp_path):
  box = Box(tmp_path)
  (box.root / "etc" / "logrotate.d").mkdir(parents=True)
  (box.root / "usr" / "share" / "f" / "logrotate.conf").write_text("x\n")
  assert box.run("configure", script=CLI).returncode == 0
  rules = box.root / "etc" / "logrotate.d" / "f"
  assert rules.read_text() == "x\n"
  rules.write_text("mine\n")
  box.run("configure", "0.17.0-2", script=CLI)
  assert rules.read_text() == "mine\n"


# ---- what an upgrade restarts -----------------------------------------

STUB = """#!/bin/sh
echo "$(basename "$0") $*" >> "$F_STUB_LOG"
case "$(basename "$0") $*" in
  "systemctl show -p MainPID --value fd.service") echo 4242;;
  "systemctl is-active --quiet fd.service") exit ${F_FD_ACTIVE:-0};;
  "systemctl is-active --quiet f-l7.service") exit ${F_L7_ACTIVE:-1};;
  "systemctl is-enabled --quiet fd.service") exit ${F_FD_ENABLED:-0};;
  "systemctl is-enabled --quiet f-terminal.socket") exit ${F_TERM_ENABLED:-1};;
  "fctl status") echo "{\\"policy_unconfirmed\\": ${F_WINDOW:-false}}";;
esac
exit 0
"""


def _upgrade(tmp_path, scripts=(POSTINST, CLI, CONSOLE), **env):
  """Run each `postinst configure` as an upgrade on a box with systemd,
  in dpkg's order (the core, f-cli, f-console), with systemctl and fctl
  replaced by a recorder; what they ran and said."""
  root = tmp_path / "root"
  (root / "etc/f").mkdir(parents=True, exist_ok=True)
  (root / "usr/share/f").mkdir(parents=True, exist_ok=True)
  (root / "usr/share/f/fd.yaml").write_text("log_level: info\n")
  bins = tmp_path / "bin"
  bins.mkdir(exist_ok=True)
  for name in ("systemctl", "fctl", "groupadd", "getent"):
    stub = bins / name
    stub.write_text(STUB)
    stub.chmod(0o755)
  log = tmp_path / "ran.log"
  log.write_text("")
  # fd's mount namespace as /proc/<pid>/mountinfo shows it.
  mounts = tmp_path / "mountinfo"
  mounts.write_text(
      "100 90 0:30 / / ro,relatime - overlay overlay rw\n" +
      "".join(f"10{i} 100 0:30 {path} {path} rw,relatime - ext4 /dev/x rw\n"
              for i, path in enumerate(env.pop("F_FD_PATHS", "").split())))
  env["F_FD_MOUNTINFO"] = str(mounts)
  env.setdefault("F_FD_EXE", "/usr/bin/fwd (deleted)")
  full = dict(os.environ, DPKG_ROOT=str(root), F_POSTINST_SYSTEMD="1",
              F_SYSTEMCTL=str(bins / "systemctl"),
              F_FCTL=str(bins / "fctl"), F_STUB_LOG=str(log),
              PATH=f"{bins}:{os.environ['PATH']}", **env)
  said = ""
  for script in scripts:
    proc = subprocess.run(["sh", str(script), "configure", "0.17.0"],
                          env=full, capture_output=True, text=True,
                          check=False)
    assert proc.returncode == 0, proc.stderr
    said += proc.stderr
  ran = [line for line in log.read_text().splitlines()
         if line.startswith("systemctl") and "restart" in line]
  return ran, said


def _enabled_by_upgrade(tmp_path, **env):
  """The `systemctl enable` lines an upgrade ran."""
  _upgrade(tmp_path, F_FD_PATHS="/sys/fs/bpf /var/lib/f /var/log/f /etc/f",
           **env)
  log = (tmp_path / "ran.log").read_text().splitlines()
  return [line for line in log if line.startswith("systemctl enable")]


def test_an_upgrade_enables_the_terminal_socket_a_new_box_would_have(
    tmp_path):
  assert _enabled_by_upgrade(tmp_path) == [
      "systemctl enable --now f-terminal.socket"]


def test_an_upgrade_leaves_an_enabled_terminal_socket_alone(tmp_path):
  assert _enabled_by_upgrade(tmp_path, F_TERM_ENABLED="0") == []


def test_an_unprovisioned_box_gets_nothing_enabled(tmp_path):
  assert _enabled_by_upgrade(tmp_path, F_FD_ENABLED="1") == []


def test_an_upgrade_restarts_fd_then_confd_then_the_console(tmp_path):
  """Each package its own unit, in the order dpkg configures them."""
  ran, said = _upgrade(tmp_path,
                       F_FD_PATHS="/sys/fs/bpf /var/lib/f /var/log/f")
  assert ran == ["systemctl try-restart fd.service",
                 "systemctl try-restart f-confd.service",
                 "systemctl try-restart einheit-f-ui.service"]
  assert "does not forward for the few seconds" in said


@pytest.mark.parametrize("exe", ["/usr/bin/fd", "/usr/bin/fd (deleted)"])
def test_an_fd_that_runs_the_old_program_is_restarted(tmp_path, exe):
  """The upgrade from f-firewall before 0.17 removed /usr/bin/fd; the
  fd that runs it is restarted onto /usr/bin/fwd, the unit's program."""
  ran, said = _upgrade(
      tmp_path, scripts=(POSTINST,), F_FD_EXE=exe,
      F_FD_PATHS="/sys/fs/bpf /var/lib/f /var/log/f /etc/f")
  assert ran == ["systemctl try-restart fd.service"]
  assert "so that it runs /usr/bin/fwd" in said


def test_a_running_f_l7_is_restarted_onto_the_new_program(tmp_path):
  """f-l7 loses only what its clients send again; fd is not touched."""
  ran, _ = _upgrade(tmp_path, scripts=(POSTINST,), F_L7_ACTIVE="0",
                    F_FD_PATHS="/sys/fs/bpf /var/lib/f /var/log/f /etc/f")
  assert ran == ["systemctl try-restart f-l7.service"]


def test_an_upgraded_fwd_is_not_restarted_for_its_name(tmp_path):
  ran, _ = _upgrade(tmp_path, scripts=(POSTINST,),
                    F_FD_EXE="/usr/bin/fwd (deleted)",
                    F_FD_PATHS="/sys/fs/bpf /var/lib/f /var/log/f /etc/f")
  assert ran == []


def test_the_old_program_is_not_restarted_inside_a_window(tmp_path):
  ran, said = _upgrade(
      tmp_path, scripts=(POSTINST,), F_FD_EXE="/usr/bin/fd (deleted)",
      F_WINDOW="true",
      F_FD_PATHS="/sys/fs/bpf /var/lib/f /var/log/f /etc/f")
  assert ran == []
  assert "NOT restarted" in said and "/usr/bin/fwd" in said


def _units_of(component):
  """The unit files CMakeLists.txt installs into one component."""
  text = (DEPLOY.parent / "CMakeLists.txt").read_text()
  units = set()
  for block in re.findall(r"install\(FILES(.*?)\)", text, re.S):
    if re.search(rf"COMPONENT {component}\b", block):
      units |= set(re.findall(r"deploy/systemd/([\w@.-]+\.(?:service|"
                              r"socket|path|timer))", block))
  return units


@pytest.mark.parametrize("component", ["core", "cli", "console",
                                       "appliance"])
def test_each_postinst_restarts_and_enables_only_its_own_units(component):
  """A package that restarts another's unit restarts it before that
  package is configured, or after it is gone."""
  text = (SCRIPTS / component / "postinst").read_text()
  touched = set(re.findall(
      r"(?:try-restart|enable --now|restart)\s+([\w@.-]+\.(?:service|"
      r"socket))", text))
  for unit in re.findall(r"for unit in ([^;]+);", text):
    touched |= set(unit.split())
  assert touched <= _units_of(component), touched - _units_of(component)


def test_an_fd_that_may_already_write_etc_f_is_not_restarted(tmp_path):
  ran, said = _upgrade(
      tmp_path, F_FD_PATHS="/sys/fs/bpf /var/lib/f /var/log/f /etc/f")
  assert ran == ["systemctl try-restart f-confd.service",
                 "systemctl try-restart einheit-f-ui.service"]
  assert said == ""


def test_fd_is_never_restarted_inside_a_confirm_window(tmp_path):
  ran, said = _upgrade(tmp_path, F_FD_PATHS="/sys/fs/bpf /var/lib/f",
                       F_WINDOW="true")
  assert "systemctl try-restart fd.service" not in ran
  assert "NOT restarted" in said and "systemctl restart fd" in said


def test_an_fd_that_is_not_running_is_not_started(tmp_path):
  ran, _ = _upgrade(tmp_path, F_FD_PATHS="", F_FD_ACTIVE="3")
  assert "systemctl try-restart fd.service" not in ran
  assert not any(" start " in line for line in ran)
