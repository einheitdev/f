#!/usr/bin/env python3
"""PTY suite for `einheit-f`'s external editor and the policy edit lock.

Nothing in this file can be reached any other way. An editor takes over
the terminal and hands it back; a refused save asks what to do and
waits for an answer; a lock is held across an editor session, which
only means anything if a SECOND process can look at it while the first
one is blocked inside `waitpid`. A test that calls the adapter sees
none of that.

The design note is `cli/docs/EDIT_LOCK.md`. The two claims under test
here are its findings 4 and 5: this product's candidate IS the file on
disk, so two sessions must not both hold configure mode, and the editor
must never run on that file directly — a refused save has to leave it
byte-for-byte what it was.

The editor is the system configuration's (`editor:` in system.yaml),
never the environment's. The "editor" is a script, installed as
`/usr/bin/nano` under `--editor-root`. That is not a shortcut: a
scripted editor can be made to read from the terminal, so the
assertion that the CLI hands the terminal over and takes it back is a
real one, and it can be made to write text nobody would type by
accident.

  suite_editor.py [path-to-einheit-f]
"""
import os
import shutil
import signal
import subprocess
import sys
import tempfile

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
      f"the framework PTY driver is not at {DRIVER}\n"
      "this suite needs the sibling `cli` checkout the build "
      "already requires\n")
  sys.exit(2)

BINARY = os.path.join(ROOT, "build", "einheit-f")

GOOD_POLICY = "# f firewall rules\ndefault drop\n"

# A `fwl` that really looks at the file it is handed: any line with
# BROKEN on it is a syntax error. A canned verdict could not tell an
# edit that reached the candidate from one that did not.
FWL = """#!/bin/sh
if [ "$1" != "check" ]; then exit 0; fi
if grep -q BROKEN "$2"; then
  echo "$2:1: syntax error near BROKEN"
  exit 1
fi
exit 0
"""

# An editor that TAKES THE TERMINAL: it announces itself on the tty and
# blocks until a line is typed at it, then writes that line into the
# buffer. If the CLI did not hand the pty over, nothing types into it.
INTERACTIVE_EDITOR = """#!/bin/sh
echo "EDITOR-OPEN $1"
read line
printf 'default drop\\n%s\\n' "$line" > "$1"
echo "EDITOR-CLOSING"
"""


def _write(path, text, executable=False):
  os.makedirs(os.path.dirname(path), exist_ok=True)
  with open(path, "w", encoding="utf-8") as f:
    f.write(text)
  if executable:
    os.chmod(path, 0o755)


class Sandbox:
  """A scratch box: a policy file, a state directory, a scripted fwl
  and whatever editor the case needs."""

  def __init__(self):
    self.root = tempfile.mkdtemp(prefix="fedit.", dir="/tmp")
    self.policy = os.path.join(self.root, "rules.fw")
    self.state = os.path.join(self.root, "state")
    self.system = os.path.join(self.root, "system.yaml")
    # The editors' root: `nano` is /usr/bin/nano under it
    # (--editor-root), and system.yaml names it.
    self.edroot = os.path.join(self.root, "edroot")
    self.home = os.path.join(self.root, "home")
    _write(self.policy, GOOD_POLICY)
    self.fwl = os.path.join(self.root, "fwl")
    _write(self.fwl, FWL, executable=True)
    os.makedirs(self.home, exist_ok=True)

  def editor(self, name, body):
    path = os.path.join(self.root, name)
    _write(path, body, executable=True)
    return path

  def use_editor(self, path, name="nano"):
    """Make the script at `path` the configured editor `name`."""
    link = os.path.join(self.edroot, "usr", "bin", name)
    os.makedirs(os.path.dirname(link), exist_ok=True)
    if os.path.lexists(link):
      os.remove(link)
    os.symlink(path, link)
    _write(self.system, f"editor: {name}\n")

  def no_editor_configured(self):
    _write(self.system, "")

  def policy_text(self):
    with open(self.policy, "r", encoding="utf-8") as f:
      return f.read()

  def cli_args(self):
    return [
        "--source", self.policy,
        "--policy-state-dir", self.state,
        "--editor-root", self.edroot,
        "--fwl", self.fwl,
        "--socket", f"ipc://{self.root}/fd.sock",
        "--system-config", self.system,
        "--networkd-dir", os.path.join(self.root, "net"),
        "--sysctl-dir", os.path.join(self.root, "sysctl"),
        "--dnsmasq-conf", os.path.join(self.root, "dnsmasq.conf"),
        "--lease-file", os.path.join(self.root, "leases"),
        "--device-journal", os.path.join(self.root, "devices.json"),
    ]

  def shell(self, **kw):
    kw.setdefault("home", self.home)
    env = dict(kw.pop("env_extra", {}) or {})
    # The environment names no editor on this box; a test that says so
    # sets these itself.
    env.setdefault("EDITOR", "")
    env.setdefault("VISUAL", "")
    return Cli(BINARY, args=self.cli_args(), env_extra=env, **kw)

  def oneshot(self, *args, timeout=30):
    env = dict(os.environ)
    env["HOME"] = self.home
    env["EDITOR"] = ""
    env["VISUAL"] = ""
    return subprocess.run(
        [BINARY, "--color", "never", "--width", "200"] +
        self.cli_args() + list(args),
        capture_output=True, text=True, timeout=timeout, check=False,
        env=env)

  def close(self):
    shutil.rmtree(self.root, ignore_errors=True)


def the_editor_takes_the_terminal_and_gives_it_back(s):
  box = Sandbox()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  cli = box.shell()
  try:
    cli.run("configure")
    opened = cli.send("edit\r", 6.0, expect="EDITOR-OPEN")
    s.check("the editor is on the operator's terminal",
            "EDITOR-OPEN" in plain(opened), opened)
    # It is waiting for input, which means the pty really was handed
    # over: nothing else is reading this terminal right now.
    typed = cli.send("allow if pkt.dst_port == 22\r", 8.0,
                     until_prompt=True)
    s.check("the editor closes and the shell comes back",
            "EDITOR-CLOSING" in plain(typed), typed)
    s.check("and the prompt is the CLI's again",
            "#" in plain(typed), typed)
    s.check("what was typed into the editor reached the candidate",
            "pkt.dst_port == 22" in box.policy_text(),
            box.policy_text())
    after = plain(cli.run("show status"))
    s.check("the shell still answers afterwards", "daemon" in after,
            after)
  finally:
    cli.close(remove_home=False)
    box.close()


def a_broken_save_is_refused_and_the_candidate_is_untouched(s):
  box = Sandbox()
  before = box.policy_text()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  cli = box.shell()
  try:
    cli.run("configure")
    cli.send("edit\r", 6.0, expect="EDITOR-OPEN")
    asked = plain(cli.send("BROKEN nonsense\r", 8.0, expect="[e]dit again"))
    s.check("at a terminal the operator is asked what to do",
            "[e]dit again" in asked and "[d]iscard" in asked, asked)
    # Enter keeps the text for later.
    out = asked + plain(cli.send("\r", 8.0, until_prompt=True))
    # The box wraps long messages across its border, so fwl's own
    # words are checked rather than the sentence they arrived in.
    s.check("the save is refused at edit time, in fwl's own words",
            "syntax error" in out and "BROKEN" in out, out)
    # The claim, as a claim about BYTES.
    s.check("and the candidate is byte-for-byte what it was",
            box.policy_text() == before, box.policy_text())
    s.check("in particular the broken text never reached it",
            "BROKEN" not in box.policy_text(), box.policy_text())
    # And the operator's typing is not thrown away with the refusal.
    s.check("the refusal says where their text is kept",
            "kept at" in out, out)
  finally:
    cli.close(remove_home=False)
    box.close()


def a_good_save_reaches_the_candidate(s):
  # The control. Without it a suite that only shows a refusal cannot
  # tell validate-on-save from an editor that never writes anything.
  box = Sandbox()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  cli = box.shell()
  try:
    cli.run("configure")
    cli.send("edit\r", 6.0, expect="EDITOR-OPEN")
    out = plain(cli.send("allow if pkt.proto == icmp\r", 8.0,
                         until_prompt=True))
    s.check("the save is accepted",
            "syntax error" not in out, out)
    s.check("and the candidate has it",
            "pkt.proto == icmp" in box.policy_text(),
            box.policy_text())
  finally:
    cli.close(remove_home=False)
    box.close()


def a_refused_save_can_be_resumed_rather_than_retyped(s):
  # Refusing a broken save AND deleting it would make validate-on-save
  # a reason to avoid the editor.
  box = Sandbox()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  cli = box.shell()
  try:
    cli.run("configure")
    cli.send("edit\r", 6.0, expect="EDITOR-OPEN")
    cli.send("BROKEN nonsense\r", 8.0, expect="[e]dit again")
    cli.send("\r", 8.0, until_prompt=True)
    # An editor that REPAIRS whatever buffer it is handed. It can only
    # succeed if the buffer it is handed still holds the rejected text.
    box.use_editor(box.editor(
        "repairer",
        "#!/bin/sh\nsed -i 's/BROKEN nonsense/allow/' \"$1\"\n"))
    out = plain(cli.run("edit", 12.0))
    s.check("the second edit is accepted", "syntax error" not in out,
            out)
    s.check("and it repaired the text the refusal kept",
            "allow" in box.policy_text(), box.policy_text())
  finally:
    cli.close(remove_home=False)
    box.close()


def a_refused_save_can_be_edited_again_at_once(s):
  box = Sandbox()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  cli = box.shell()
  try:
    cli.run("configure")
    cli.send("edit\r", 6.0, expect="EDITOR-OPEN")
    cli.send("BROKEN nonsense\r", 8.0, expect="[e]dit again")
    again = plain(cli.send("e\r", 8.0, expect="EDITOR-OPEN"))
    s.check("`e` opens the editor again", "EDITOR-OPEN" in again, again)
    out = plain(cli.send("allow if pkt.proto == icmp\r", 8.0,
                         until_prompt=True))
    s.check("and the second save is accepted",
            "pkt.proto == icmp" in box.policy_text(), out)
    s.check("with the change shown", "+" in out and "icmp" in out, out)
  finally:
    cli.close(remove_home=False)
    box.close()


def a_refused_save_can_be_discarded(s):
  box = Sandbox()
  before = box.policy_text()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  cli = box.shell()
  try:
    cli.run("configure")
    cli.send("edit\r", 6.0, expect="EDITOR-OPEN")
    cli.send("BROKEN nonsense\r", 8.0, expect="[e]dit again")
    out = plain(cli.send("d\r", 8.0, until_prompt=True))
    s.check("`d` discards it", "discarded" in out, out)
    s.check("and the candidate is what it was",
            box.policy_text() == before, box.policy_text())
    # The next `edit` starts from the candidate, not the broken text.
    seen = plain(cli.send("edit\r", 6.0, expect="EDITOR-OPEN"))
    cli.send("allow\r", 8.0, until_prompt=True)
    s.check("and the next edit starts again from the candidate",
            "reopening" not in seen, seen)
  finally:
    cli.close(remove_home=False)
    box.close()


def the_environment_does_not_choose_the_editor(s):
  # $EDITOR and $VISUAL name nothing: only system.yaml's `editor:`.
  box = Sandbox()
  marker = os.path.join(box.root, "env-editor-ran")
  env_editor = box.editor("env-editor", f"#!/bin/sh\ntouch {marker}\n")
  box.no_editor_configured()
  cli = box.shell(env_extra={"EDITOR": env_editor, "VISUAL": env_editor})
  try:
    cli.run("configure")
    out = plain(cli.run("edit", 8.0))
    s.check("with no editor configured, `edit` says so",
            "no editor is configured" in out, out)
    s.check("and says how to choose one", "set editor" in out, out)
    s.check("and the environment's editor never ran",
            not os.path.exists(marker), out)
  finally:
    cli.close(remove_home=False)
    box.close()


def set_editor_is_a_system_setting(s):
  # `set editor` stages `editor:` in the system configuration, and
  # `edit` in the same session uses it.
  box = Sandbox()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  box.no_editor_configured()
  cli = box.shell()
  try:
    shown = plain(cli.run("show editor", 8.0))
    s.check("`show editor` lists the editors and what is installed",
            "nano" in shown and "emacs-nox" in shown and "yes" in shown,
            shown)
    cli.run("configure")
    bad = plain(cli.run("set editor /bin/sh", 8.0))
    s.check("a command is not an editor", "not an editor" in bad, bad)
    staged = plain(cli.run("set editor nano", 8.0))
    s.check("`set editor nano` is staged like any system edit",
            "staged" in staged, staged)
    opened = plain(cli.send("edit\r", 6.0, expect="EDITOR-OPEN"))
    s.check("and `edit` runs it", "EDITOR-OPEN" in opened, opened)
    cli.send("allow\r", 8.0, until_prompt=True)
    diff = plain(cli.run("show diff system", 8.0))
    s.check("the change is the system configuration's",
            "editor: nano" in diff, diff)
  finally:
    cli.close(remove_home=False)
    box.close()


def a_box_without_the_configured_editor_names_the_package(s):
  box = Sandbox()
  _write(box.system, "editor: zile\n")
  cli = box.shell()
  try:
    cli.run("configure")
    out = plain(cli.run("edit", 8.0))
    s.check("it refuses rather than running another editor",
            "zile" in out and "not installed" in out, out)
    s.check("and names the package", "apt install zile" in out, out)
  finally:
    cli.close(remove_home=False)
    box.close()


def a_lock_is_held_for_as_long_as_the_editor_is_open(s):
  """The sentence the whole item turns on, put as a measurement.

  While the editor is open the CLI is blocked in `waitpid` and sends
  nothing at all. A second operator looking at the box must see a
  session that is silent BECAUSE somebody is typing in it — not one
  that merely looks abandoned.
  """
  box = Sandbox()
  editor = box.editor("term-editor", INTERACTIVE_EDITOR)
  box.use_editor(editor)
  cli = box.shell()
  try:
    cli.run("configure")
    cli.send("edit\r", 6.0, expect="EDITOR-OPEN")

    # A SECOND einheit-f, while the first is inside the editor.
    view = box.oneshot("show", "configure", "lock")
    text = view.stdout + view.stderr
    s.check("the lock is held while the editor is open",
            "held by" in text or "alice" in text or "editor" in text,
            text)
    s.check("and it names the editor that is running",
            "nano" in text, text)
    s.check("and reports the holder as still running",
            "still running" in text, text)

    # A second operator cannot enter configure mode meanwhile.
    blocked = box.oneshot("configure")
    s.check("a second configure is refused while the editor is open",
            blocked.returncode != 0 or
            "held" in (blocked.stdout + blocked.stderr),
            blocked.stdout + blocked.stderr)

    cli.send("allow\r", 8.0, until_prompt=True)
    after = box.oneshot("show", "configure", "lock")
    s.check("the editor is no longer reported once it closes",
            "nano" not in (after.stdout + after.stderr),
            after.stdout + after.stderr)
  finally:
    cli.close(remove_home=False)
    box.close()


def a_session_whose_process_died_does_not_wedge_the_box(s):
  """The dropped SSH connection, with an editor open.

  The lock this product writes names the OPERATOR's process, because
  the policy transport runs inside `einheit-f`. Killing it is what a
  severed connection does, and the next `configure` must get the box
  back without anybody having to force anything.
  """
  box = Sandbox()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  cli = box.shell()
  try:
    cli.run("configure")
    cli.send("edit\r", 6.0, expect="EDITOR-OPEN")
    held = box.oneshot("show", "configure", "lock")
    s.check("the lock is held to begin with",
            "still running" in (held.stdout + held.stderr),
            held.stdout + held.stderr)

    os.kill(cli.pid, signal.SIGKILL)
    try:
      os.waitpid(cli.pid, 0)
    except ChildProcessError:
      pass

    stale = box.oneshot("show", "configure", "lock")
    text = stale.stdout + stale.stderr
    s.check("afterwards the box reports the lock as stale",
            "the lock is stale" in text or "gone" in text, text)
    reclaimed = box.oneshot("configure")
    out = reclaimed.stdout + reclaimed.stderr
    s.check("and a plain `configure` gets the box back",
            reclaimed.returncode == 0, out)
    s.check("saying whose session it cleaned up rather than doing it "
            "silently", "reclaimed" in out, out)
    s.check("and naming where the policy they started from was kept",
            "stash" in out, out)
  finally:
    box.close()


def two_sessions_opened_in_the_same_second_are_still_two(s):
  """Session ids must be unique across PROCESSES, not just within one.

  The lock compares session ids, and `AcquireEditLock` treats a
  matching id as "our own session refreshing itself". So two
  `einheit-f` processes that mint the same id are two operators the
  lock cannot tell apart, and the second walks straight into a held
  candidate without a word. The old id was
  `s-<epoch-seconds>-<counter>` with a per-process counter, which
  collides for every pair of sessions opened in the same second —
  which is what a script, or a second login, does.

  Back to back one-shots put exactly that: the first process is gone
  by the time the second runs, so the second must RECLAIM and say so.
  With colliding ids it says nothing at all, because it thinks it is
  the same session coming back.
  """
  box = Sandbox()
  try:
    first = box.oneshot("configure")
    s.check("the first configure opens", first.returncode == 0,
            first.stdout + first.stderr)
    second = box.oneshot("configure")
    out = second.stdout + second.stderr
    s.check("the second configure opens too", second.returncode == 0,
            out)
    s.check("and it knows it displaced a different session",
            "reclaimed" in out or "taken over" in out, out)
    s.check("naming the session it replaced rather than silently "
            "adopting it", "session s-" in out, out)
  finally:
    box.close()


def clear_configure_lock_frees_the_box_without_taking_it(s):
  box = Sandbox()
  box.use_editor(box.editor("term-editor", INTERACTIVE_EDITOR))
  cli = box.shell()
  try:
    cli.run("configure")
    refused = box.oneshot("clear", "configure", "lock")
    s.check("a live holder is not released without the word",
            "still has a running session" in
            (refused.stdout + refused.stderr),
            refused.stdout + refused.stderr)
    forced = box.oneshot("clear", "configure", "lock", "force")
    s.check("`force` releases it", forced.returncode == 0,
            forced.stdout + forced.stderr)
    # Freeing it is not taking it.
    opened = box.oneshot("configure")
    s.check("and configure mode is then free", opened.returncode == 0,
            opened.stdout + opened.stderr)
    # The operator who lost it is told, rather than committing into a
    # session that no longer owns anything.
    lost = plain(cli.run("commit", 12.0))
    s.check("the displaced session cannot commit",
            "taken over" in lost, lost)
  finally:
    cli.close(remove_home=False)
    box.close()


CASES = [
    the_editor_takes_the_terminal_and_gives_it_back,
    a_good_save_reaches_the_candidate,
    a_broken_save_is_refused_and_the_candidate_is_untouched,
    a_refused_save_can_be_resumed_rather_than_retyped,
    a_refused_save_can_be_edited_again_at_once,
    a_refused_save_can_be_discarded,
    the_environment_does_not_choose_the_editor,
    set_editor_is_a_system_setting,
    a_box_without_the_configured_editor_names_the_package,
    a_lock_is_held_for_as_long_as_the_editor_is_open,
    a_session_whose_process_died_does_not_wedge_the_box,
    two_sessions_opened_in_the_same_second_are_still_two,
    clear_configure_lock_frees_the_box_without_taking_it,
]

if __name__ == "__main__":
  import role
  role.require_admin("f-editor")
  if len(sys.argv) > 1:
    BINARY = sys.argv[1]
  suite = Suite("f-editor")
  sys.exit(suite.run(CASES, BINARY))
