#!/usr/bin/env python3
"""PTY suite for `show log`, `follow` and `log explore` on a terminal.

What the unit tests cannot reach: a follow that is ended by Ctrl-C and
leaves the shell standing, a full-screen explorer that follows new
lines at the bottom and counts them while scrolled up, both in a
`--locked` session as the console's terminal runs it. The lines come
from a real f-confd running the real `journal` verb over a fake
journalctl (fake_journalctl.py) that the test writes entries into.

  suite_log.py [path-to-einheit-f] [path-to-f-confd]
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
DRIVER = os.path.join(
    os.environ.get("F_CLI_DIR")
    or os.path.abspath(os.path.join(ROOT, "..", "cli")),
    "tests", "pty")
sys.path.insert(0, DRIVER)
sys.path.insert(0, HERE)
try:
  from ptycli import Cli, Suite, plain  # noqa: E402
except ImportError:  # pragma: no cover - a missing sibling checkout
  sys.stderr.write(f"the framework PTY driver is not at {DRIVER}\n")
  sys.exit(2)
import fake_journalctl  # noqa: E402

BINARY = os.path.join(ROOT, "build", "einheit-f")
CONFD = os.path.join(ROOT, "build", "f-confd")

SYSTEM_YAML = """zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.10.0.1/24
    zone: lan
"""

ARROW_UP = "\x1b[A"


class LogBox:
  """A scratch tree, an f-confd of its own and a journal to write in.

  Under /tmp: a unix socket's path is capped at ~107 bytes.
  """

  def __init__(self):
    self.root = tempfile.mkdtemp(prefix="fptylog.", dir="/tmp")
    for sub in ("net", "sysctl", "state", "home"):
      os.makedirs(os.path.join(self.root, sub), exist_ok=True)
    self.system = os.path.join(self.root, "system.yaml")
    with open(self.system, "w", encoding="utf-8") as f:
      f.write(SYSTEM_YAML)
    self.journalctl = fake_journalctl.write_journalctl(self.root)
    self.confd_sock = f"ipc://{self.root}/confd.sock"
    self.confd = None
    self.confd_why = ""
    now = time.time()
    self.add(now - 30, "fd.service", 6, "fd attached lan0")
    self.add(now - 20, "f-dnsmasq.service", 3, "dnsmasq lease refused")
    self.add(now - 10, "ssh.service", 4,
             "Failed password for invalid user admin")
    self._start_confd()

  def add(self, seconds, unit, priority, message):
    """One more line in the journal."""
    fake_journalctl.append_entry(self.root, seconds, unit, priority,
                                 message)

  def _start_confd(self):
    if not os.path.exists(CONFD):
      self.confd_why = f"no f-confd binary at {CONFD}"
      return
    log = open(os.path.join(self.root, "confd.log"), "wb")
    self.confd = subprocess.Popen(
        [CONFD, "-c", self.system,
         "--state-dir", os.path.join(self.root, "state"),
         "--control", self.confd_sock,
         "--events", f"ipc://{self.root}/confd.pub",
         "--networkd-dir", os.path.join(self.root, "net"),
         "--sysctl-dir", os.path.join(self.root, "sysctl"),
         "--dnsmasq-conf", os.path.join(self.root, "dnsmasq.conf"),
         "--journalctl", self.journalctl,
         "--no-console-setup",
         "--no-activate"],
        stdout=log, stderr=log)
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
        "--ui-users", os.path.join(self.root, "ui-users"),
        "--ui-users-group", "",
    ]

  def shell(self, locked=False, **kw):
    kw.setdefault("home", os.path.join(self.root, "home"))
    args = self.cli_args() + (["--locked"] if locked else [])
    return Cli(BINARY, args=args, **kw)

  def oneshot(self, *args):
    return subprocess.run(
        [BINARY, "--color", "never"] + self.cli_args() + list(args),
        capture_output=True, text=True, timeout=60, check=False)

  def close(self):
    if self.confd is not None:
      self.confd.terminate()
      try:
        self.confd.wait(timeout=5)
      except subprocess.TimeoutExpired:
        self.confd.kill()
    shutil.rmtree(self.root, ignore_errors=True)


def _box(s, what):
  box = LogBox()
  if box.confd is None:
    s.skip(what, box.confd_why)
    box.close()
    return None
  return box


def show_log_prints_the_lines_newest_last(s):
  box = _box(s, "show log")
  if box is None:
    return
  cli = box.shell(cols=120)
  try:
    out = plain(cli.run("show log"))
    s.check("a header names the columns",
            "TIME" in out and "PRIORITY" in out and "MESSAGE" in out, out)
    s.check("oldest first",
            out.find("fd attached lan0") < out.find("lease refused")
            < out.find("Failed password"), out)
    lines = [ln for ln in out.replace("\r", "").split("\n") if ln.strip()]
    s.check("the newest is the last line above the prompt",
            len(lines) >= 2 and "Failed password" in lines[-2], out)
    s.check("a unit by its word", "| dnsmasq" in out or "│ dnsmasq" in out,
            out)
    out = plain(cli.run("show log dnsmasq priority err"))
    s.check("the filter is the journal's",
            "lease refused" in out and "attached" not in out, out)
    out = plain(cli.run("show log 1"))
    s.check("`show log <lines>` still works",
            "Failed password" in out and "lease refused" not in out, out)
    out = plain(cli.run("logs dnsmasq"))
    s.check("`logs` is `show log`", "lease refused" in out, out)
    out = plain(cli.run("show log grep nothing-like-this"))
    s.check("nothing matched says so", "no log lines match" in out, out)
    out = plain(cli.run("show log since 5m"))
    s.check("a period in the console's grammar, said in its words",
            "Last 5 minutes" in out and "Failed password" in out, out)
    s.check("and the times' zone in the header", "TIME (" in out, out)
    out = plain(cli.run("show log since today until now"))
    s.check("today is the box's day", "lease refused" in out, out)
    out = plain(cli.run("show log since soon"))
    s.check("a time that does not read says why",
            "'soon' is not a time" in out, out)
  finally:
    cli.close()
    box.close()


def _follow(s, box, locked):
  cli = box.shell(cols=120, locked=locked)
  tag = " (locked)" if locked else ""
  try:
    out = plain(cli.send("show log fd follow\r", 6.0, expect="attached"))
    s.check("follow prints the matching lines" + tag,
            "fd attached lan0" in out, out)
    box.add(time.time(), "fd.service", 6, "fd reloaded the policy")
    box.add(time.time(), "ssh.service", 6, "not this unit")
    out = plain(cli.drain(8.0, expect="reloaded"))
    s.check("and a new one as it arrives" + tag,
            "fd reloaded the policy" in out, out)
    s.check("of the units asked for only" + tag,
            "not this unit" not in out, out)
    cli.send("\x03", 1.5)
    s.check("Ctrl-C ends it and not the shell" + tag, cli.alive())
    out = plain(cli.run("show log 1"))
    s.check("which still answers" + tag, "not this unit" in out, out)
  finally:
    cli.close()


def follow_prints_new_lines_until_ctrl_c(s):
  box = _box(s, "follow")
  if box is None:
    return
  try:
    _follow(s, box, locked=False)
  finally:
    box.close()


def _explore(s, box, locked):
  cli = box.shell(rows=30, cols=120, locked=locked)
  tag = " (locked)" if locked else ""
  try:
    out = plain(cli.send("log explore\r", 10.0, expect="following new"))
    s.check("the explorer draws" + tag, "log: f's units" in out, out)
    s.check("with the lines" + tag, "Failed password" in out, out)
    box.add(time.time(), "fd.service", 6, "a brand new line")
    out = plain(cli.drain(8.0, expect="a brand new line"))
    s.check("at the bottom it follows" + tag, "a brand new line" in out,
            out)
    cli.send(ARROW_UP, 1.0)
    box.add(time.time(), "fd.service", 6, "while scrolled up")
    out = plain(cli.drain(8.0, expect="1 new line"))
    s.check("scrolled up it pauses and counts" + tag, "1 new line" in out,
            out)
    out = plain(cli.send("G", 1.5))
    s.check("End follows again" + tag, "following new lines" in out, out)
    cli.send("t", 0.5)
    cli.send("1h", 0.5)
    out = plain(cli.send("\r", 2.0))
    s.check("t takes a time range in the console's grammar" + tag,
            "Last 1 hour" in out, out)
    cli.send("/", 0.5)
    cli.send("lease", 0.5)
    out = plain(cli.send("\r", 1.5))
    s.check("a search lands on its match" + tag, "\"lease\"" in out, out)
    out = plain(cli.send("\r", 1.5))
    s.check("Enter shows the line's fields" + tag,
            "cursor" in out and "s=fake;i=2" in out, out)
    cli.send("\r", 1.0)
    cli.send("q", 1.5)
    s.check("q returns to the shell" + tag, cli.alive())
    out = plain(cli.run("show log 1"))
    s.check("which still answers" + tag, "while scrolled up" in out, out)
  finally:
    cli.close()


def explore_follows_pauses_and_searches(s):
  box = _box(s, "log explore")
  if box is None:
    return
  try:
    _explore(s, box, locked=False)
  finally:
    box.close()


def a_locked_session_follows_and_explores(s):
  box = _box(s, "locked")
  if box is None:
    return
  try:
    _follow(s, box, locked=True)
    _explore(s, box, locked=True)
  finally:
    box.close()


def oneshot_writes_json_lines(s):
  box = _box(s, "oneshot")
  if box is None:
    return
  try:
    r = box.oneshot("--format", "json", "show", "log", "sshd")
    s.check("a one-shot `show log` exits 0", r.returncode == 0,
            r.stdout + r.stderr)
    lines = [json.loads(ln) for ln in r.stdout.splitlines() if ln]
    s.check("one JSON object a line",
            len(lines) == 1 and lines[0].get("priority") == "warning",
            r.stdout)
    r = box.oneshot("show", "log", "nginx")
    s.check("a word that is no unit is refused",
            r.returncode != 0 and "not a unit" in r.stdout + r.stderr,
            r.stdout + r.stderr)
  finally:
    box.close()


def pipes_and_completion(s):
  box = _box(s, "pipes")
  if box is None:
    return
  cli = box.shell(cols=120)
  try:
    out = plain(cli.run("show log | grep lease"))
    s.check("| grep keeps the caption and the header",
            "any time" in out and "PRIORITY" in out, out)
    s.check("and only the entries that match",
            "lease refused" in out and "attached" not in out, out)
    out = plain(cli.run("show log | tail 1"))
    s.check("| tail is the newest", "Failed password" in out and
            "lease refused" not in out and "PRIORITY" in out, out)
    out = plain(cli.run("log explore | grep x"))
    s.check("the explorer is not piped", "takes the whole terminal" in out,
            out)
    # The pipe captures before f's own hook runs the follow, at the
    # prompt as in a one-shot, so the follow is refused here too and
    # does not stream past the filter.
    out = plain(cli.run("show log fd follow | grep x", 6.0))
    refused = "grep <text>" in out
    s.check("at the prompt a follow through a pipe is refused, with the "
            "way", refused and "attached" not in out, out)
    if not refused:
      cli.send("\x03", 1.0)
    cli.send("show log fd priority w")
    out = plain(cli.send("\t", 1.2))
    s.check("Tab completes a priority", "warning" in out, out)
    cli.send("\x03", 0.8)
    cli.send("show log dnsm")
    out = plain(cli.send("\t", 1.2))
    s.check("Tab completes a unit", "dnsmasq" in out, out)
    cli.send("\x03", 0.8)
  finally:
    cli.close()
  try:
    r = box.oneshot("show", "log", "fd", "follow", "|", "grep", "x")
    s.check("a one-shot follow through a pipe is refused, with the way",
            r.returncode != 0 and "grep <text>" in r.stdout + r.stderr,
            r.stdout + r.stderr)
    r = box.oneshot("show", "log", "|", "grep", "lease")
    s.check("a one-shot show log through a pipe is filtered",
            r.returncode == 0 and "lease refused" in r.stdout and
            "attached" not in r.stdout, r.stdout + r.stderr)
  finally:
    box.close()


CASES = [
    show_log_prints_the_lines_newest_last,
    follow_prints_new_lines_until_ctrl_c,
    explore_follows_pauses_and_searches,
    a_locked_session_follows_and_explores,
    oneshot_writes_json_lines,
    pipes_and_completion,
]

if __name__ == "__main__":
  import role
  role.require_admin("einheit-f-pty-log")
  if len(sys.argv) > 1:
    BINARY = sys.argv[1]
  if len(sys.argv) > 2:
    CONFD = sys.argv[2]
  sys.exit(Suite("einheit-f-pty-log").run(CASES, BINARY))
