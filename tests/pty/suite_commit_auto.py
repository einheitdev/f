#!/usr/bin/env python3
"""PTY suite for `apply system auto` — the health-gated apply.

The gtest cases drive the runtime and the adapter directly. This drives
the thing an operator actually touches: `einheit-f` on a terminal,
talking over a socket to a REAL `f-confd` process that owns the revert
timer and runs the check. Nothing here is in-process, which is the only
way to test the claim the feature makes — that the check runs on the
box, in the daemon, and outlives the session that armed it.

Every case asserts what the CHECK did. A suite that armed a window,
waited, and found the configuration still in place would pass equally
on a build where nothing ever ran a check; the marker files these
scripts write are how the difference is made visible.

  suite_commit_auto.py [path-to-einheit-f] [path-to-f-confd]
"""
import os
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
# The framework's tree is wherever the build took it from
# (cmake/frameworks.cmake): CTest passes F_CLI_DIR, and a hand run
# beside a sibling checkout falls back to ../cli.
DRIVER = os.path.join(
    os.environ.get("F_CLI_DIR")
    or os.path.abspath(os.path.join(ROOT, "..", "cli")),
    "tests", "pty")
sys.path.insert(0, DRIVER)
try:
  from ptycli import Cli, Suite, plain  # noqa: E402
except ImportError:  # pragma: no cover - a missing sibling checkout
  sys.stderr.write(
      f"the framework PTY driver is not at {DRIVER}\n")
  sys.exit(2)

BINARY = os.path.join(ROOT, "build", "einheit-f")
CONFD = os.path.join(ROOT, "build", "f-confd")

SYSTEM_YAML = """zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: {address}
    zone: lan
"""


class Sandbox:
  """A scratch /etc/f with a real f-confd of its own.

  The socket lives directly under /tmp: a unix socket path is capped
  at ~107 bytes and zmq reports overrun as `File name too long`, which
  reads as a daemon bug rather than as a test that named its socket
  badly.
  """

  def __init__(self, health_timeout=None, health_interval="0.2"):
    self.root = tempfile.mkdtemp(prefix="fauto.", dir="/tmp")
    for sub in ("net", "sysctl", "state", "home", "bin"):
      os.makedirs(os.path.join(self.root, sub), exist_ok=True)
    self.system = os.path.join(self.root, "system.yaml")
    self.write_config("10.10.0.1/24")
    self.confd_sock = f"ipc://{self.root}/confd.sock"
    self.confd = None
    self.confd_why = ""
    self._start_confd(health_timeout, health_interval)

  def write_config(self, address):
    with open(self.system, "w", encoding="utf-8") as f:
      f.write(SYSTEM_YAML.format(address=address))

  def config_text(self):
    with open(self.system, encoding="utf-8") as f:
      return f.read()

  def script(self, name, body):
    """Drop an executable check script and return its absolute path."""
    path = os.path.join(self.root, "bin", name)
    with open(path, "w", encoding="utf-8") as f:
      f.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path

  def _start_confd(self, health_timeout, health_interval):
    if not os.path.exists(CONFD):
      self.confd_why = f"no f-confd binary at {CONFD}"
      return
    log = open(os.path.join(self.root, "confd.log"), "wb")
    cmd = [CONFD, "-c", self.system,
           "--state-dir", os.path.join(self.root, "state"),
           "--control", self.confd_sock,
           "--events", f"ipc://{self.root}/confd.pub",
           "--networkd-dir", os.path.join(self.root, "net"),
           "--sysctl-dir", os.path.join(self.root, "sysctl"),
           "--dnsmasq-conf", os.path.join(self.root, "dnsmasq.conf"),
           # fd is not running in this sandbox, and saying so
           # explicitly keeps the `counter` probe pointed somewhere
           # harmless rather than at the machine's real socket.
           "--fd-socket", f"ipc://{self.root}/fd.sock",
           "--health-interval", health_interval,
           # Writes artifacts, reloads nothing: this runs on the
           # workstation and must not reconfigure it.
           "--no-activate"]
    if health_timeout is not None:
      cmd += ["--health-timeout", health_timeout]
    self.confd = subprocess.Popen(cmd, stdout=log, stderr=log)
    path = self.confd_sock[len("ipc://"):]
    for _ in range(60):
      if os.path.exists(path):
        return
      if self.confd.poll() is not None:
        self.confd_why = "f-confd exited during startup"
        self.confd = None
        return
      time.sleep(0.1)
    self.confd_why = "f-confd never created its socket"

  def cli_args(self):
    return [
        "--system-config", self.system,
        "--networkd-dir", os.path.join(self.root, "net"),
        "--sysctl-dir", os.path.join(self.root, "sysctl"),
        "--dnsmasq-conf", os.path.join(self.root, "dnsmasq.conf"),
        "--confd-socket", self.confd_sock,
        "--socket", f"ipc://{self.root}/fd.sock",
        "--source", os.path.join(self.root, "rules.fw"),
        "--lease-file", os.path.join(self.root, "leases"),
        "--device-journal", os.path.join(self.root, "devices.json"),
    ]

  def shell(self, **kw):
    kw.setdefault("home", os.path.join(self.root, "home"))
    return Cli(BINARY, args=self.cli_args(), **kw)

  def oneshot(self, *args):
    return subprocess.run(
        [BINARY, "--color", "never"] + self.cli_args() + list(args),
        capture_output=True, text=True, timeout=120, check=False)

  def baseline_revision(self, s):
    """Record one plain revision, so there is something to revert TO.

    The auto-revert restores the commit BEFORE the one it is watching,
    and the first commit on a virgin box has none — f-confd says so
    (`no configuration to apply and no baseline recorded`) rather than
    applying an empty configuration over a working one. Every case
    here that expects a rollback therefore starts from a configured
    box, which is also the only state a real appliance is ever in when
    an operator reaches for this verb.
    """
    r = self.oneshot("apply", "system")
    s.check("a baseline revision was recorded",
            "revision" in (r.stdout + r.stderr), r.stdout + r.stderr)

  def close(self):
    if self.confd is not None:
      self.confd.terminate()
      try:
        self.confd.wait(timeout=5)
      except subprocess.TimeoutExpired:
        self.confd.kill()
    shutil.rmtree(self.root, ignore_errors=True)


def wait_for(pred, timeout=15.0, step=0.1):
  """Poll until pred() is true; return its final value."""
  deadline = time.time() + timeout
  while time.time() < deadline:
    if pred():
      return True
    time.sleep(step)
  return pred()


# -- the verb is reachable from the terminal --------------------------


def the_shell_offers_the_verb_and_its_grammar(s):
  box = Sandbox()
  cli = box.shell(rows=200, cols=200)
  try:
    s.check("f-confd came up", box.confd is not None, box.confd_why)
    # `--help` carries the one-screen overview since `help` was
    # rethought; the verb is found the way any verb is, by its word.
    index = box.oneshot("help", "apply").stdout
    s.check("`einheit-f help apply` lists apply system auto",
            "apply system auto" in index, index)
    detail = plain(cli.run("help apply system auto"))
    s.check("its help names a check to type",
            "counter <name> increasing" in detail, detail)
    s.check("and says only a healthy verdict keeps the change",
            "healthy" in detail, detail)
  finally:
    cli.close()
    box.close()


def a_check_this_box_does_not_have_is_refused_with_the_menu(s):
  box = Sandbox()
  cli = box.shell(rows=200, cols=200)
  try:
    box.write_config("192.168.7.1/24")
    out = plain(cli.run("apply system auto 5 vibes good"))
    s.check("the refusal does not pretend to apply",
            "applied" not in out.lower() or "not" in out.lower(), out)
    s.check("and it is the menu as well as the refusal",
            "counter <name> increasing" in out, out)
    # Nothing was armed, so a later `confirm system` has nothing to do.
    after = plain(cli.run("confirm system"))
    s.check("no window was opened behind the refusal",
            "no commit-confirm is pending" in after or
            "not_pending" in after or "no confirm" in after.lower(),
            after)
  finally:
    cli.close()
    box.close()


# -- the arming, the check, and the rollback --------------------------


def a_failing_check_rolls_back_and_the_check_demonstrably_ran(s):
  box = Sandbox()
  marker = os.path.join(box.root, "ran")
  check = box.script(
      "no.sh",
      "#!/bin/sh\necho ran >> %s\nexit 1\n" % marker)
  cli = box.shell(rows=200, cols=200)
  try:
    s.check("f-confd came up", box.confd is not None, box.confd_why)
    box.baseline_revision(s)
    box.write_config("192.168.7.1/24")
    out = plain(cli.run(f"apply system auto 0.05 script {check}"))
    s.check("the reply says what is watching the window",
            "WATCHING" in out and check in out, out)
    s.check("and names both operator overrides",
            "confirm system" in out and "rollback system" in out, out)

    # The check RAN. Without this the next assertion is satisfied by a
    # build that arms a window and never evaluates anything.
    s.check("the check was executed on the box",
            wait_for(lambda: os.path.exists(marker), 10), marker)

    # And the rollback actually restored the previous configuration —
    # asserted on the file f-confd writes, not on the reply text.
    s.check("the previous configuration is back on disk",
            wait_for(lambda: "10.10.0.1/24" in box.config_text(), 20),
            box.config_text())
  finally:
    cli.close()
    box.close()


def a_healthy_check_confirms_and_nothing_reverts_afterwards(s):
  box = Sandbox()
  marker = os.path.join(box.root, "ran")
  check = box.script(
      "yes.sh",
      "#!/bin/sh\necho ran >> %s\nexit 0\n" % marker)
  cli = box.shell(rows=200, cols=200)
  try:
    box.write_config("192.168.8.1/24")
    plain(cli.run(f"apply system auto 0.15 script {check}"))
    s.check("the check ran",
            wait_for(lambda: os.path.exists(marker), 10), marker)
    s.check("the new configuration is the one on disk",
            "192.168.8.1/24" in box.config_text(), box.config_text())
    # The window's deadline is ~9s away. If the healthy verdict did
    # not close it, the revert fires and this goes red.
    time.sleep(12)
    s.check("and nothing reverted it after the deadline passed",
            "192.168.8.1/24" in box.config_text(), box.config_text())
    status = plain(cli.run("show system"))
    s.check("`show system` reports no open window",
            "CONFIRM PENDING" not in status, status)
  finally:
    cli.close()
    box.close()


def a_check_killed_mid_run_still_rolls_back(s):
  """Fail-closed, at its sharpest.

  A health check that dies is indistinguishable from a box that died,
  so it must be treated as one. The script here parks and reports its
  own pid; the suite SIGKILLs it while the window is open, exactly as
  an OOM kill or a wedged box would, and the box has to come back.
  """
  box = Sandbox(health_timeout="30")
  pidfile = os.path.join(box.root, "pid")
  check = box.script(
      "park.sh",
      "#!/bin/sh\necho $$ > %s\nsleep 300\n" % pidfile)
  cli = box.shell(rows=200, cols=200)
  try:
    box.baseline_revision(s)
    box.write_config("192.168.9.1/24")
    plain(cli.run(f"apply system auto 0.08 script {check}"))
    s.check("the check started",
            wait_for(lambda: os.path.exists(pidfile), 10), pidfile)
    with open(pidfile, encoding="utf-8") as f:
      pid = int(f.read().strip())
    os.kill(pid, signal.SIGKILL)
    s.check("the check is gone",
            wait_for(lambda: not _alive(pid), 10), str(pid))
    # A killed check confirms nothing, so the deadline stands and the
    # box restores itself.
    s.check("the box came back on its own",
            wait_for(lambda: "10.10.0.1/24" in box.config_text(), 25),
            box.config_text())
  finally:
    cli.close()
    box.close()


def a_hung_check_is_killed_at_the_hard_timeout(s):
  box = Sandbox(health_timeout="2")
  pidfile = os.path.join(box.root, "pid")
  check = box.script(
      "hang.sh",
      "#!/bin/sh\necho $$ > %s\nsleep 300\n" % pidfile)
  cli = box.shell(rows=200, cols=200)
  try:
    box.write_config("192.168.11.1/24")
    plain(cli.run(f"apply system auto 0.2 script {check}"))
    s.check("the check started",
            wait_for(lambda: os.path.exists(pidfile), 10), pidfile)
    with open(pidfile, encoding="utf-8") as f:
      pid = int(f.read().strip())
    # The daemon's own hard timeout reaps it — nobody in this test
    # signalled anything.
    s.check("the hard timeout killed it",
            wait_for(lambda: not _alive(pid), 20), str(pid))
    status = plain(cli.run("show system"))
    s.check("and the box says the check timed out rather than failed",
            "timed_out" in status, status)
  finally:
    cli.close()
    box.close()


# -- what a reconnecting operator can see and do ----------------------


def show_system_reports_the_check_and_what_it_last_saw(s):
  box = Sandbox()
  cli = box.shell(rows=200, cols=200)
  try:
    box.write_config("192.168.12.1/24")
    plain(cli.run("apply system auto 5 counter lan_total increasing"))
    # fd is not running in this sandbox, so the counter cannot be read
    # — which is a `could_not_run`, not a counter of zero.

    def has_state():
      return "could_not_run" in plain(cli.run("show system"))

    s.check("the open window names its check and its verdict",
            wait_for(has_state, 15), plain(cli.run("show system")))
    status = plain(cli.run("show system"))
    s.check("the check is quoted in full",
            "counter lan_total increasing" in status, status)
    s.check("and the countdown is still there",
            "CONFIRM PENDING" in status, status)
  finally:
    cli.close()
    box.close()


def the_operator_can_still_confirm_early(s):
  box = Sandbox()
  check = box.script("never.sh", "#!/bin/sh\nexit 1\n")
  cli = box.shell(rows=200, cols=200)
  try:
    box.write_config("192.168.13.1/24")
    plain(cli.run(f"apply system auto 0.3 script {check}"))
    out = plain(cli.run("confirm system"))
    s.check("`confirm system` is accepted", "confirmed" in out.lower(),
            out)
    # 18 seconds of window remained; if the confirm had not closed it,
    # the revert would fire inside this wait.
    time.sleep(20)
    s.check("the operator's confirm beat a check that said no",
            "192.168.13.1/24" in box.config_text(), box.config_text())
  finally:
    cli.close()
    box.close()


def a_confd_restart_leaves_the_window_armed_and_unwatched(s):
  """The check does not survive the daemon; the window does.

  Re-running it on startup would hand a configuration that is crashing
  f-confd a fresh chance to be confirmed on every restart, so it is
  not re-run — and the box says so instead of leaving an operator to
  believe something is still watching.
  """
  box = Sandbox()
  marker = os.path.join(box.root, "ran")
  cli = box.shell(rows=200, cols=200)
  try:
    box.write_config("192.168.14.1/24")
    # A long window, and a check that will not have finished its first
    # sleep before we kill the daemon.
    slow = box.script(
        "slow.sh",
        "#!/bin/sh\nsleep 30\necho ran >> %s\nexit 0\n" % marker)
    plain(cli.run(f"apply system auto 20 script {slow}"))
    time.sleep(1.0)
    box.confd.kill()
    box.confd.wait(timeout=5)
    box.confd = None
    box._start_confd(None, "0.2")
    s.check("f-confd came back", box.confd is not None, box.confd_why)
    status = plain(cli.run("show system"))
    s.check("the window is still open across the restart",
            "CONFIRM PENDING" in status, status)
    s.check("and the box says nothing is checking it",
            "abandoned" in status or "NOTHING IS CHECKING" in status,
            status)
    s.check("the check was not silently re-run",
            not os.path.exists(marker), marker)
  finally:
    cli.close()
    box.close()


def _alive(pid):
  try:
    os.kill(pid, 0)
  except ProcessLookupError:
    return False
  except PermissionError:
    return True
  return True


CASES = [
    the_shell_offers_the_verb_and_its_grammar,
    a_check_this_box_does_not_have_is_refused_with_the_menu,
    a_failing_check_rolls_back_and_the_check_demonstrably_ran,
    a_healthy_check_confirms_and_nothing_reverts_afterwards,
    a_check_killed_mid_run_still_rolls_back,
    a_hung_check_is_killed_at_the_hard_timeout,
    show_system_reports_the_check_and_what_it_last_saw,
    the_operator_can_still_confirm_early,
    a_confd_restart_leaves_the_window_armed_and_unwatched,
]

if __name__ == "__main__":
  import role
  role.require_admin("apply-system-auto-pty")
  if len(sys.argv) > 1:
    BINARY = sys.argv[1]
  if len(sys.argv) > 2:
    CONFD = sys.argv[2]
  sys.exit(Suite("apply-system-auto-pty").run(CASES, BINARY))
