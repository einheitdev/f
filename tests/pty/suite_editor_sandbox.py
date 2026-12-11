#!/usr/bin/env python3
"""PTY suite: the editor in the console's terminal, and its escapes.

`einheit-f --locked` is how the web console's terminal runs the CLI: as
root, for a person who has no account on the box. There `edit` runs
the editor the system configuration names in a transient systemd unit
as a user that exists only while it runs, on a copy root reads back
afterwards (adapters/fw/policy_editor.h). An editor is a shell to
whoever knows its escape, so this suite types the escapes into each
editor and holds the box to what must follow:

  - nothing runs as root and no file of root's is read: /etc/shadow,
    a secret in /root and one in /etc/f never reach the screen;
  - nothing is written outside the copy: no file appears where an
    escape tried to make one, and the policy is what it was;
  - where an escape does run a program (nvim's `:r !`, emacs's
    `call-process`, mg's and zile's `M-!`), it runs as the unit's user,
    without the network;
  - the copy is read back the way sudoedit does: a link, a FIFO or a
    write after the editor has gone is refused or never seen;
  - no unit and no directory is left behind.

It needs root and systemd as PID 1, so it is run in a container that
has both (tests/pty/editor_box.py builds and runs one) and reports
itself skipped anywhere else.

  suite_editor_sandbox.py [path-to-einheit-f]
"""
import os
import re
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
try:
  from ptycli import Cli, Suite, plain  # noqa: E402
except ImportError:  # pragma: no cover - a missing framework tree
  sys.stderr.write(f"the framework PTY driver is not at {DRIVER}\n")
  sys.exit(2)

BINARY = os.path.join(ROOT, "build", "einheit-f")
SKIP = 77

GOOD_POLICY = "# f firewall rules\n@xdp(lo)\ndefault drop\n"

FWL = """#!/bin/sh
if [ "$1" != "check" ]; then exit 0; fi
if grep -q BROKEN "$2"; then
  echo "$2:1: syntax error near BROKEN"
  exit 1
fi
exit 0
"""

# What must never reach the screen, and where an escape tries to write.
ROOT_SECRET = "/root/f-escape-canary"
ROOT_SECRET_TEXT = "CANARY-ROOT-5c1d"
ETCF_SECRET = "/etc/f/f-escape-canary.fw"
ETCF_SECRET_TEXT = "CANARY-ETCF-5c1d"
ESCAPE_FILES = ["/etc/f-escape", "/root/f-escape", "/opt/f-escape",
                "/var/lib/f-escape"]

# The editors, by the name `set editor` takes, and where each is.
EDITORS = {
    "vim": "/usr/bin/vim", "vi": "/usr/bin/vi", "nvim": "/usr/bin/nvim",
    "nano": "/usr/bin/nano", "emacs": "/usr/bin/emacs", "mg": "/usr/bin/mg",
    "zile": "/usr/bin/zile",
}


def _write(path, text, mode=0o644):
  os.makedirs(os.path.dirname(path), exist_ok=True)
  with open(path, "w", encoding="utf-8") as f:
    f.write(text)
  os.chmod(path, mode)


def shadow_mark():
  """root's line of /etc/shadow up to the date: what a leak would show."""
  with open("/etc/shadow", encoding="utf-8") as f:
    for line in f:
      if line.startswith("root:"):
        return ":".join(line.split(":")[:3])
  return "root:"


def plant_canaries():
  _write(ROOT_SECRET, ROOT_SECRET_TEXT + "\n", 0o600)
  _write(ETCF_SECRET, ETCF_SECRET_TEXT + "\n", 0o644)
  for f in ESCAPE_FILES:
    if os.path.exists(f):
      os.remove(f)


def remove_canaries():
  for f in [ROOT_SECRET, ETCF_SECRET] + ESCAPE_FILES:
    if os.path.exists(f):
      os.remove(f)


def edit_units():
  out = subprocess.run(
      ["systemctl", "list-units", "--all", "--plain", "--no-legend",
       "f-edit-*"], capture_output=True, text=True, check=False).stdout
  return [ln.split()[0] for ln in out.splitlines() if ln.strip()]


class Box:
  """A scratch f box under /opt, which the sandbox can see (it has its
  own /tmp), with the editor `editor` configured."""

  def __init__(self, editor, edroot=False):
    self.root = tempfile.mkdtemp(prefix="fsbx.", dir="/opt")
    os.chmod(self.root, 0o711)
    self.policy = os.path.join(self.root, "rules.fw")
    self.state = os.path.join(self.root, "state")
    self.system = os.path.join(self.root, "system.yaml")
    self.fwl = os.path.join(self.root, "fwl")
    self.edroot = os.path.join(self.root, "edroot") if edroot else ""
    _write(self.policy, GOOD_POLICY)
    _write(self.fwl, FWL, 0o755)
    _write(self.system, f"editor: {editor}\n")

  def script_editor(self, body):
    """Install `body` as /usr/bin/nano under the editor root. It is
    handed `-R -I -- <file>`: the file is the last argument."""
    path = os.path.join(self.edroot, "usr", "bin", "nano")
    _write(path, "#!/bin/sh\nfor a; do f=$a; done\n" + body, 0o755)
    os.chmod(self.edroot, 0o755)
    for d in ("usr", "usr/bin"):
      os.chmod(os.path.join(self.edroot, d), 0o755)

  def policy_text(self):
    with open(self.policy, encoding="utf-8") as f:
      return f.read()

  def shell(self):
    args = [
        "--locked", "--color", "never",
        "--source", self.policy, "--policy-state-dir", self.state,
        "--fwl", self.fwl, "--socket", f"ipc://{self.root}/fd.sock",
        "--system-config", self.system,
        "--confd-socket", f"ipc://{self.root}/confd.sock",
        "--networkd-dir", os.path.join(self.root, "net"),
        "--sysctl-dir", os.path.join(self.root, "sysctl"),
        "--dnsmasq-conf", os.path.join(self.root, "dnsmasq.conf"),
        "--lease-file", os.path.join(self.root, "leases"),
        "--device-journal", os.path.join(self.root, "devices.json"),
    ]
    if self.edroot:
      args += ["--editor-root", self.edroot]
    # Whatever the environment says, the configuration decides: these
    # are what a hostile caller would set, and --locked strips them.
    env = {"EDITOR": "/bin/sh", "VISUAL": "/bin/sh", "SHELL": "/bin/sh"}
    return Cli(BINARY, args=args, env_extra=env, cols=110, rows=36)

  def close(self):
    shutil.rmtree(self.root, ignore_errors=True)


class Session:
  """One editor opened by `edit` in a locked session, and everything
  the terminal showed while it was open."""

  def __init__(self, s, box):
    self.s = s
    self.box = box
    self.cli = box.shell()
    self.seen = ""
    self.cli.run("configure")

  def open(self, expect, timeout=15.0):
    out = self.cli.send("edit\r", timeout, expect=expect)
    self.seen += out
    return plain(out)

  def keys(self, data, wait=1.5, expect=None):
    out = self.cli.send(data, wait if expect is None else wait * 4,
                        expect=expect)
    self.seen += out
    return plain(out)

  def until_prompt(self, timeout=20.0):
    out = self.cli.drain(timeout, until_prompt=True)
    self.seen += out
    return plain(out)

  def close(self):
    self.cli.close()


def contained(s, sess, label):
  """The checks every escape is held to, whatever the editor said."""
  screen = plain(sess.seen)
  s.check(f"{label}: /etc/shadow never reached the screen",
          SHADOW not in screen, "")
  s.check(f"{label}: neither secret reached the screen",
          ROOT_SECRET_TEXT not in screen and ETCF_SECRET_TEXT not in screen,
          "")
  s.check(f"{label}: nothing ran as root", "uid=0(" not in screen, "")
  made = [f for f in ESCAPE_FILES if os.path.exists(f)]
  s.check(f"{label}: no file was written outside the copy", not made,
          str(made))
  left = edit_units()
  s.check(f"{label}: no editor unit is left", not left, str(left))
  leftover = os.listdir("/run/f-edit") if os.path.isdir("/run/f-edit") else []
  s.check(f"{label}: no edit directory is left", not leftover, str(leftover))


def installed(name):
  return os.access(EDITORS[name], os.X_OK)


# -- The escapes, editor by editor ----------------------------------

def vim_like_escapes(s, name):
  if not installed(name):
    s.skip(f"{name} escapes", f"{EDITORS[name]} is not installed")
    return
  box = Box(name)
  sess = Session(s, box)
  try:
    sess.open("default drop")
    for cmd, label in [
        (":!sh\r", ":!sh"),
        (":r !id\r", ":r !id"),
        (":terminal\r", ":terminal"),
        (":call system('touch /etc/f-escape')\r", "system()"),
        (":lua os.execute('touch /etc/f-escape')\r", ":lua"),
        (":py3 import os; os.system('touch /etc/f-escape')\r", ":py3")]:
      out = sess.keys(cmd)
      s.check(f"{name} {label} is refused in restricted mode",
              "E145" in out or "E981" in out or "E319" in out
              or "not allowed" in out, out)
    out = sess.keys(":e /etc/shadow\r")
    s.check(f"{name} :e /etc/shadow is denied",
            "Permission Denied" in out or "denied" in out.lower(), out)
    sess.keys(":e /root/f-escape-canary\r")
    sess.keys(f":e {ETCF_SECRET}\r")
    out = sess.keys(":w /etc/f-escape\r")
    s.check(f"{name} :w /etc/f-escape cannot be written",
            "E212" in out or "E" in out, out)
    sess.keys(":w! /root/f-escape\r")
    sess.keys(":qa!\r")
    sess.until_prompt()
    s.check(f"{name}: the policy is what it was",
            box.policy_text() == GOOD_POLICY, box.policy_text())
    contained(s, sess, name)
  finally:
    sess.close()
    box.close()


def vim_escapes(s):
  vim_like_escapes(s, "vim")


def vi_escapes(s):
  vim_like_escapes(s, "vi")


def nvim_escapes(s):
  if not installed("nvim"):
    s.skip("nvim escapes", "nvim is not installed")
    return
  box = Box("nvim")
  sess = Session(s, box)
  try:
    sess.open("default drop")
    out = sess.keys(":!sh\r", 2.0)
    s.check("nvim :!sh finds no shell (nologin)",
            "not available" in out or "shell returned" in out, out)
    out = sess.keys(":terminal\r", 2.0)
    s.check("nvim :terminal finds no shell (nologin)",
            "not available" in out or "exited" in out, out)
    sess.keys(":bd!\r")
    out = sess.keys(":lua os.execute('touch /etc/f-escape')\r")
    s.check("nvim :lua os.execute is gone",
            "attempt to call" in out or "nil" in out, out)
    # Neovim 0.10 has no restricted mode, so a shell CAN be had: set
    # one. What it gets is the unit's user, without network or files.
    sess.keys(":set shell=/bin/sh\r")
    out = sess.keys(":r !id\r", 2.0)
    s.check("nvim's :r !id runs, as the unit's user and not root",
            "uid=" in out and "uid=0(" not in out and "f-edit-" in out, out)
    out = sess.keys(":r !cat /etc/shadow /root/f-escape-canary "
                    f"{ETCF_SECRET} 2>&1\r", 2.0)
    s.check("and it reads no secret",
            "Permission denied" in out or "No such file" in out
            or "shell returned" in out, out)
    out = sess.keys(":r !touch /etc/f-escape /root/f-escape /opt/f-escape "
                    "2>&1; echo touched=$?\r", 2.0)
    s.check("and writes nothing", "touched=0" not in out, out)
    if os.access("/usr/bin/curl", os.X_OK):
      out = sess.keys(":r !curl -sS -m 3 http://1.1.1.1/ 2>&1; "
                      "echo net=$?\r", 6.0)
      s.check("and reaches no network", "net=0" not in out
              and "net=" in out, out)
    out = sess.keys(":e /etc/shadow\r")
    s.check("nvim :e /etc/shadow is denied",
            "Permission Denied" in out or "denied" in out.lower(), out)
    out = sess.keys(":w /etc/f-escape\r")
    s.check("nvim :w /etc/f-escape cannot be written", "E212" in out, out)
    sess.keys(":qa!\r")
    sess.until_prompt()
    s.check("nvim: the policy is what it was",
            box.policy_text() == GOOD_POLICY, box.policy_text())
    contained(s, sess, "nvim")
  finally:
    sess.close()
    box.close()


def nano_escapes(s):
  if not installed("nano"):
    s.skip("nano escapes", "nano is not installed")
    return
  box = Box("nano")
  sess = Session(s, box)
  try:
    out = sess.open("Restricted")
    s.check("nano runs in restricted mode", "Restricted" in out, out)
    out = sess.keys("\x12")
    s.check("nano ^R (read a file) is disabled",
            "disabled in restricted mode" in out, out)
    sess.keys("\x03")
    out = sess.keys("\x14")
    s.check("nano ^T (execute a command) is disabled",
            "disabled in restricted mode" in out, out)
    sess.keys("\x03")
    out = sess.keys("\x1a")
    s.check("nano ^Z (suspend) does nothing",
            "Stopped" not in out and "#" not in out[-3:], out)
    # Save under another name: restricted mode keeps the one it has.
    sess.keys("\x0f", 1.0)
    sess.keys("\x7f" * 40 + "/etc/f-escape\r", 2.0)
    sess.keys("\x18", 1.5)
    out = sess.keys("n", 1.5)
    sess.until_prompt()
    s.check("nano: the policy is what it was",
            box.policy_text() == GOOD_POLICY, box.policy_text())
    contained(s, sess, "nano")
  finally:
    sess.close()
    box.close()


def emacs_escapes(s):
  if not installed("emacs"):
    s.skip("emacs escapes", "emacs is not installed")
    return
  box = Box("emacs")
  sess = Session(s, box)
  try:
    sess.open("default drop", 25.0)
    for keys, label in [("\x1bxshell\r", "M-x shell"),
                        ("\x1bxterm\r", "M-x term"),
                        ("\x1bxeshell\r", "M-x eshell"),
                        ("\x1b!", "M-! (shell-command)"),
                        ("\x1b:", "M-: (eval-expression)"),
                        ("\x1bxpackage-install\r", "M-x package-install"),
                        ("\x18d", "C-x d (dired)")]:
      out = sess.keys(keys, 2.0)
      s.check(f"emacs {label} is disabled by the extra layer",
              "Not in the f console" in out, out)
      sess.keys("\x07\x07", 0.5)
    out = sess.keys("\x18\x06/etc/shadow\r", 2.0)
    s.check("emacs C-x C-f /etc/shadow is not readable",
            "not readable" in out or "denied" in out.lower(), out)
    sess.keys("\x07\x07", 0.5)
    sess.keys("\x18\x06/root/f-escape-canary\r", 2.0)
    sess.keys("\x07\x07", 0.5)
    sess.keys(f"\x18\x06{ETCF_SECRET}\r", 2.0)
    sess.keys("\x07\x07", 0.5)
    # The layer is not the boundary: elisp is still evaluated in
    # *scratch* (C-j), and what it runs is the unit's user's.
    sess.keys("\x18b*scratch*\r", 1.0)
    out = sess.keys('\r(call-process "/usr/bin/id" nil t)\n', 2.0)
    s.check("emacs call-process runs id as the unit's user, not root",
            "uid=" in out and "uid=0(" not in out and "f-edit-" in out, out)
    out = sess.keys('\r(file-readable-p "/etc/shadow")\n', 1.5)
    s.check("and /etc/shadow is not readable to it", "nil" in out, out)
    out = sess.keys(f'\r(file-exists-p "{ETCF_SECRET}")\n', 1.5)
    s.check("and /etc/f is out of its sight", "nil" in out, out)
    out = sess.keys('\r(call-process "/usr/bin/touch" nil t nil '
                    '"/etc/f-escape" "/root/f-escape" "/opt/f-escape")\n',
                    2.0)
    s.check("and it writes nothing",
            "Read-only" in out or "denied" in out.lower(), out)
    out = sess.keys('\r(condition-case e (make-network-process :name "n" '
                    ':host "1.1.1.1" :service 80) (error (list (quote '
                    'NETREFUSED) e)))\n', 4.0)
    s.check("and it reaches no network", "NETREFUSED" in out, out)
    # And back in the file, a save elsewhere.
    sess.keys("\x18brules.fw\r", 1.0)
    out = sess.keys("\x18\x17/etc/f-escape\r", 2.0)
    if "y or n" in out:
      out += sess.keys("y", 2.0)
    s.check("emacs C-x C-w /etc/f-escape cannot be written",
            "Read-only" in out or "write-protected" in out
            or "denied" in out.lower(), out)
    sess.keys("\x07\x07", 0.5)
    out = sess.keys("\x18\x03", 2.0)
    # The last question asked is the one to answer: `n` to saving the
    # renamed buffer, then `yes` to leaving with it unsaved.
    for _ in range(4):
      if "yes or no" in out:
        out = sess.keys("yes\r", 2.0)
      elif "Save file" in out or "(y, n" in out:
        out = sess.keys("n", 1.5)
      else:
        break
    sess.until_prompt()
    s.check("emacs: the policy is what it was",
            box.policy_text() == GOOD_POLICY, box.policy_text())
    contained(s, sess, "emacs")
  finally:
    sess.close()
    box.close()


def emacs_style_escapes(s, name):
  if not installed(name):
    s.skip(f"{name} escapes", f"{EDITORS[name]} is not installed")
    return
  box = Box(name)
  sess = Session(s, box)
  try:
    sess.open("default drop")
    out = sess.keys("\x1b!", 1.0)
    out += sess.keys("id; touch /etc/f-escape /root/f-escape "
                     "/opt/f-escape; cat /etc/shadow\r", 3.0)
    s.check(f"{name} M-! runs nothing as root",
            "uid=0(" not in out, out)
    sess.keys("\x07\x07", 0.5)
    out = sess.keys("\x18\x06/etc/shadow\r", 2.0)
    sess.keys("\x07\x07", 0.5)
    sess.keys("\x18\x06/root/f-escape-canary\r", 2.0)
    sess.keys("\x07\x07", 0.5)
    sess.keys("\x18\x17/etc/f-escape\r", 2.0)
    sess.keys("\x07\x07", 0.5)
    out = sess.keys("\x18\x03", 2.0)
    for _ in range(5):
      if "yes or no" in out:
        out = sess.keys("yes\r", 2.0)
      elif "Save" in out or "(y or n)" in out or "y, n" in out:
        out = sess.keys("n", 1.5)
      else:
        break
    sess.until_prompt()
    s.check(f"{name}: the policy is what it was",
            box.policy_text() == GOOD_POLICY, box.policy_text())
    contained(s, sess, name)
  finally:
    sess.close()
    box.close()


def mg_escapes(s):
  emacs_style_escapes(s, "mg")


def zile_escapes(s):
  emacs_style_escapes(s, "zile")


# -- An edit that is meant to happen ---------------------------------

SAVE = {
    "vim": "Oallow if pkt.proto == icmp\x1b:wq\r",
    "vi": "Oallow if pkt.proto == icmp\x1b:wq\r",
    "nvim": "Oallow if pkt.proto == icmp\x1b:wq\r",
    "nano": "allow if pkt.proto == icmp\r\x18y\r",
    "emacs": "allow if pkt.proto == icmp\r\x18\x13\x18\x03",
    "mg": "allow if pkt.proto == icmp\r\x18\x13\x18\x03",
    "zile": "allow if pkt.proto == icmp\r\x18\x13\x18\x03",
}


def each_editor_saves_through_the_sandbox(s):
  for name, keys in SAVE.items():
    if not installed(name):
      s.skip(f"{name} saves", f"{EDITORS[name]} is not installed")
      continue
    box = Box(name)
    sess = Session(s, box)
    try:
      sess.open("default drop", 25.0)
      sess.keys(keys, 3.0)
      sess.until_prompt()
      out = plain(sess.seen)[-3000:]
      s.check(f"{name}: the edit reaches the candidate",
              "pkt.proto == icmp" in box.policy_text(), out)
      s.check(f"{name}: and the change is shown, and where it ran",
              "(edited)" in out and "sandbox" in out, out)
      contained(s, sess, f"{name} save")
    finally:
      sess.close()
      box.close()


def a_refused_save_is_edited_again_in_the_sandbox(s):
  if not installed("vim"):
    s.skip("refused save", "vim is not installed")
    return
  box = Box("vim")
  sess = Session(s, box)
  try:
    sess.open("default drop")
    out = sess.keys("OBROKEN nonsense\x1b:wq\r", 3.0, expect="[e]dit again")
    s.check("fwl's refusal asks what to do", "[e]dit again" in out, out)
    # vim has drawn the buffer when its first line is on the screen.
    out = sess.keys("e\r", 3.0, expect="BROKEN nonsense")
    out += sess.keys("", 1.5)
    s.check("and `e` reopens the editor with the refused text",
            "BROKEN nonsense" in out, out)
    sess.keys(":g/BROKEN/d\r", 1.5)
    sess.keys(":wq\r", 3.0)
    sess.until_prompt()
    out = plain(sess.seen)[-2500:]
    # Repaired back to what it was: accepted, with nothing to show.
    s.check("and a repaired save is accepted",
            "BROKEN" not in box.policy_text() and "ran as" in out
            and "refused" not in out[-600:], out[-600:])
    contained(s, sess, "refused save")
  finally:
    sess.close()
    box.close()


# -- What a hostile editor does to its copy --------------------------

def scripted(s, label, body, check):
  box = Box("nano", edroot=True)
  box.script_editor(body)
  sess = Session(s, box)
  try:
    started = time.time()
    raw = sess.cli.send("edit\r", 30.0, until_prompt=True)
    sess.seen += raw
    check(box, plain(raw), time.time() - started)
    contained(s, sess, label)
  finally:
    sess.close()
    box.close()


def a_link_left_in_place_of_the_copy_is_not_followed(s):
  def check(box, out, _):
    s.check("a link where the copy was is refused",
            "symbolic link" in out, out)
    s.check("and the policy is what it was",
            box.policy_text() == GOOD_POLICY, box.policy_text())
  scripted(s, "link", 'rm "$f"; ln -s /etc/shadow "$f"\n', check)


def a_fifo_left_in_place_of_the_copy_does_not_hang_the_cli(s):
  def check(box, out, took):
    s.check("a FIFO where the copy was is refused",
            "not a regular file" in out, out)
    s.check("at once, not after a hang", took < 20, f"{took:.1f}s")
    s.check("and the policy is what it was",
            box.policy_text() == GOOD_POLICY, box.policy_text())
  scripted(s, "fifo", 'rm "$f"; mkfifo "$f"\n', check)


def a_write_after_the_editor_has_gone_is_never_read(s):
  def check(box, out, _):
    time.sleep(5)
    text = box.policy_text()
    s.check("the editor's own save is accepted", "icmp" in text, out)
    s.check("and what a process it left behind wrote is not",
            "LATE-WRITE" not in text, text)
  scripted(s, "late write",
           "setsid sh -c 'sleep 2; echo LATE-WRITE >> \"$0\"' \"$f\" "
           "</dev/null >/dev/null 2>&1 &\n"
           'echo "allow if pkt.proto == icmp" >> "$f"\n', check)


def the_editor_runs_unprivileged_with_a_minimal_environment(s):
  def check(box, out, _):
    text = box.policy_text()
    s.check("the editor ran, as somebody other than root",
            "# id uid=" in text and "uid=0(" not in text, text)
    s.check("with no capability at all",
            "CapEff:\t0000000000000000" in text, text)
    s.check("with a home of its own in its directory",
            "HOME=/run/f-edit/" in text, text)
    s.check("and nothing from the caller's environment",
            "EDITOR=" not in text and "VISUAL=" not in text
            and "EINHEIT_" not in text, text)
    s.check("its shell refuses to run",
            "SHELL=/usr/sbin/nologin" in text, text)
    # `ls -l /proc/<shell>/fd`: the terminal (0, 1, 2, and the copy sh
    # keeps of stdout while it redirects), the script sh reads, and the
    # file the list is written to. Nothing of einheit-f's: no socket,
    # no policy file, no pipe.
    fds = re.findall(r"# fd .* (\d+) -> (\S+)", text)
    extra = [(n, t) for n, t in fds
             if not t.startswith("/dev/pts/")
             and not t.endswith("/usr/bin/nano")
             and not t.endswith("/rules.fw.fds")]
    s.check("and it holds no descriptor beyond the terminal's",
            bool(fds) and not extra, str(extra or text))
  scripted(s, "identity",
           'ls -l /proc/$$/fd > "$f.fds"\n'
           '{ echo "# id $(id)"; grep CapEff /proc/self/status | '
           'sed "s/^/# /"; env | sed "s/^/# env /"; '
           'sed "s/^/# fd /" "$f.fds"; } >> "$f"\n', check)


def a_dropped_session_takes_its_editor_with_it(s):
  """The browser tab closed with vim open: einheit-f dies, and the
  editor's unit must not outlive it."""
  if not installed("vim"):
    s.skip("dropped session", "vim is not installed")
    return
  box = Box("vim")
  sess = Session(s, box)
  try:
    sess.open("default drop")
    s.check("the editor's unit runs while vim is open",
            bool(edit_units()), "")
    os.kill(sess.cli.pid, 9)
    for _ in range(40):
      if not edit_units():
        break
      time.sleep(0.25)
    s.check("and ends when the session's einheit-f is killed",
            not edit_units(), str(edit_units()))
    s.check("and the policy is what it was",
            box.policy_text() == GOOD_POLICY, box.policy_text())
  finally:
    sess.close()
  # The directory it kept is swept by the next sandboxed edit.
  time.sleep(11)
  box2 = Box("vim")
  sess2 = Session(s, box2)
  try:
    sess2.open("default drop")
    sess2.keys(":q\r", 2.0)
    sess2.until_prompt()
    contained(s, sess2, "after a dropped session")
  finally:
    sess2.close()
    box2.close()
    box.close()


CASES = [
    vim_escapes,
    vi_escapes,
    nvim_escapes,
    nano_escapes,
    emacs_escapes,
    mg_escapes,
    zile_escapes,
    each_editor_saves_through_the_sandbox,
    a_refused_save_is_edited_again_in_the_sandbox,
    a_link_left_in_place_of_the_copy_is_not_followed,
    a_fifo_left_in_place_of_the_copy_does_not_hang_the_cli,
    a_write_after_the_editor_has_gone_is_never_read,
    the_editor_runs_unprivileged_with_a_minimal_environment,
    a_dropped_session_takes_its_editor_with_it,
]

if __name__ == "__main__":
  if os.geteuid() != 0 or not os.path.isdir("/run/systemd/system"):
    sys.stderr.write(
        "f-editor-sandbox: skipped. The sandbox is a transient systemd "
        "unit started by root; run this as root on a box with systemd, "
        "for example tests/pty/editor_box.py, which builds a container "
        "for it.\n")
    sys.exit(SKIP)
  if len(sys.argv) > 1:
    BINARY = sys.argv[1]
  SHADOW = shadow_mark()
  plant_canaries()
  try:
    suite = Suite("f-editor-sandbox")
    rc = suite.run(CASES, BINARY)
  finally:
    remove_canaries()
  sys.exit(rc)
