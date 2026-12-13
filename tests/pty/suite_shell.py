#!/usr/bin/env python3
"""PTY suite for `einheit-f` — the product shell, on a real terminal.

Before this file `f`'s CLI had no terminal testing at all. Everything
drove one-shot commands or the adapter directly, which is why the
office-deployment rehearsal found `--help` listing nothing, `?`
answering "no matching command" and `--width` silently squeezing
output — three defects a person found by walking the box and no test
could have.

The driver is the framework's (`cli/tests/pty/ptycli.py`), pointed at
the product binary, so the harness lives in one place and each product
supplies its own cases.

Two halves:

  * the terminal surface — help, `?`, TAB, width, Ctrl-C — which is
    the class the rehearsal was made of;
  * the history feature end to end on the PRODUCT, including the
    commit join against a real `f-confd` in a sandbox.

  suite_shell.py [path-to-einheit-f] [path-to-f-confd]
"""
import os
import shutil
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
      f"the framework PTY driver is not at {DRIVER}\n"
      "this suite needs the sibling `cli` checkout the build "
      "already requires\n")
  sys.exit(2)

BINARY = os.path.join(ROOT, "build", "einheit-f")
CONFD = os.path.join(ROOT, "build", "f-confd")
USER = os.environ.get("USER", "operator")
SECRET = "Zq7-tr0ub4dor-XK"

SYSTEM_YAML = """zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.10.0.1/24
    zone: lan
"""


class Sandbox:
  """A scratch /etc/f, and optionally an f-confd of its own.

  The socket directory is under /tmp rather than a deep scratch path
  because a unix socket path is capped at ~107 bytes and zmq throws
  `File name too long` past it — a failure that reads as a bug in the
  daemon rather than in the test that named the socket.
  """

  def __init__(self, with_confd=False):
    self.root = tempfile.mkdtemp(prefix="fpty.", dir="/tmp")
    for sub in ("net", "sysctl", "state", "home"):
      os.makedirs(os.path.join(self.root, sub), exist_ok=True)
    self.system = os.path.join(self.root, "system.yaml")
    with open(self.system, "w", encoding="utf-8") as f:
      f.write(SYSTEM_YAML)
    self.confd_sock = f"ipc://{self.root}/confd.sock"
    self.confd = None
    self.confd_why = ""
    if with_confd:
      self._start_confd()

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
         # Writes the artifacts, reloads nothing. This suite runs on
         # the workstation; a daemon that restarted systemd-networkd
         # here would be reconfiguring the machine running the test.
         "--no-activate"],
        stdout=log, stderr=log)
    # Wait for the socket rather than sleeping a guess.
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
        # Root here is root in a user namespace, where the UI's group
        # does not map; giving the file to it is the real box's job.
        "--ui-users-group", "",
    ]

  def shell(self, **kw):
    kw.setdefault("home", os.path.join(self.root, "home"))
    return Cli(BINARY, args=self.cli_args(), **kw)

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


# -- the terminal surface the rehearsal walked ------------------------


def help_lists_the_commands_this_box_has(s):
  # `--help` listing nothing was one of the three rehearsal findings.
  box = Sandbox()
  try:
    r = box.oneshot("--help")
    text = r.stdout + r.stderr
    s.check("--help exits cleanly", r.returncode == 0, text)
    s.check("--help names the product", "einheit-f" in text, text)
    s.check("--help documents an option", "--format" in text, text)
    s.check("--help names commands to start with, as laid out",
            "Look               show status" in text, text)
    s.check("and how to reach the rest", "einheit-f help all" in text,
            text)
    cli = box.shell(rows=200, cols=200)
    try:
      index = plain(cli.run("help"))
      s.check("in-shell `help` lists more than a header",
              index.count("\n") > 8, index)
      s.check("and lists a product verb", "show status" in index,
              index)
    finally:
      cli.close()
  finally:
    box.close()


def _answer(raw):
  """The lines a command printed: without the line it was typed on
  and without the prompt that came back."""
  lines = plain(raw).replace("\r", "").split("\n")
  return lines[1:-1]


def help_is_one_screen_and_says_where_to_start(s):
  # `help` was an index of every command, 138 rows on this product:
  # six screens, in the order of the alphabet. What an operator who
  # types it wants is where to start, on the screen they have.
  box = Sandbox()
  cli = box.shell(rows=25, cols=80)
  try:
    raw = cli.run("help")
    shown = plain(raw).replace("\r", "").split("\n")
    s.check("`help`, the line it was typed on and the next prompt fit "
            "in 25 rows", len(shown) <= 25, f"{len(shown)} rows")
    wide = [ln for ln in shown if len(ln) > 80]
    s.check("and no line is wider than 80 columns", not wide, wide)
    text = "\n".join(shown)
    for title in ("Look", "Change the policy", "Change the system",
                  "Apply and confirm", "Finding more"):
      s.check(f"it has the group `{title}`", title in text, text)
    for command in ("show status", "set rule", "set address",
                    "commit confirmed", "confirm", "rollback now",
                    "help <word>", "help <command>", "help all"):
      s.check(f"and names `{command}`", command in text, text)
    s.check("it is not the index", "apply system auto" not in text, text)
    s.check("nothing is drawn in ANSI colour 8 or colour 0",
            "\x1b[90m" not in raw and "\x1b[30m" not in raw, repr(raw))
    # The pager must not have been asked for a screen that fits.
    s.check("and the prompt came straight back", cli.alive())
  finally:
    cli.close()
    box.close()


def help_with_a_word_lists_what_starts_with_it(s):
  # `help set` answered "no such command 'set'": true, and no use to
  # somebody asking what there is to set.
  box = Sandbox()
  cli = box.shell(rows=60, cols=100)
  try:
    out = "\n".join(_answer(cli.run("help set")))
    s.check("`help set` is not refused", "no such command" not in out
            and "error" not in out, out)
    s.check("it says how many there are",
            "commands start with `set`" in out, out)
    for command in ("set rule", "set forward", "set address", "set zone",
                    "set dhcp", "set mtu"):
      s.check(f"it lists `{command}`", command in out, out)
    s.check("under the headings of `help`",
            "Change the policy" in out and "Change the system" in out,
            out)
    s.check("and lists nothing that does not start with it",
            "show status" not in out, out)

    deeper = "\n".join(_answer(cli.run("help set dh")))
    s.check("`help set dh` narrows it, by abbreviation",
            "set dhcp" in deeper and "set dns" not in deeper, deeper)

    index = _answer(cli.run("help all"))
    s.check("`help all` is the whole index", len(index) > 100,
            f"{len(index)} lines")
    s.check("with the commands the overview leaves out",
            any("apply system auto" in ln for ln in index), index[:5])
  finally:
    cli.close()
    box.close()


def help_with_a_command_shows_its_page(s):
  box = Sandbox()
  cli = box.shell(rows=60, cols=80)
  try:
    page = _answer(cli.run("help set rule"))
    out = "\n".join(page)
    s.check("`help set rule` starts with the usage line",
            bool(page) and page[0].startswith(
                "set rule <zone> allow|drop|reject|count"), out)
    s.check("names each argument with its help",
            "Arguments" in out and "Zone whose block to edit" in out, out)
    s.check("gives an example that can be typed",
            "set rule lan allow tcp 9443" in out, out)
    s.check("and is not clipped", "clipped" not in out, out)
    wide = [ln for ln in page if len(ln) > 80]
    s.check("nor wider than the terminal", not wide, wide)
    s.check("an admin is not told about a role they hold",
            "refused" not in out, out)
  finally:
    cli.close()
    box.close()


def help_with_a_word_nothing_starts_with_suggests(s):
  box = Sandbox()
  cli = box.shell(rows=40, cols=100)
  try:
    typo = "\n".join(_answer(cli.run("help shwo")))
    s.check("`help shwo` says nothing starts with it",
            "no command starts with 'shwo'" in typo, typo)
    s.check("suggests the word that was meant",
            "did you mean `show`?" in typo, typo)
    s.check("and points back at `help`", "`help` alone" in typo, typo)

    none = "\n".join(_answer(cli.run("help nosuch")))
    s.check("`help nosuch` says so", "no command starts with 'nosuch'"
            in none, none)
    s.check("and points back at `help`", "`help` alone" in none, none)

    under = "\n".join(_answer(cli.run("help set rlue")))
    s.check("`help set rlue` knows it was under `set`",
            "nothing under `set` starts with 'rlue'" in under, under)
    s.check("and suggests `set rule`",
            "did you mean `set rule`?" in under, under)
    s.check("the shell is still there", cli.alive())
  finally:
    cli.close()
    box.close()


def help_works_without_a_shell(s):
  # `einheit-f help` answered "`help` is an interactive shell command".
  # It is pure output, and the one thing somebody who has not opened
  # the shell yet would ask.
  box = Sandbox()
  try:
    r = box.oneshot("help")
    s.check("`einheit-f help` exits 0", r.returncode == 0,
            r.stdout + r.stderr)
    s.check("with the overview", "Finding more" in r.stdout and
            "show status" in r.stdout, r.stdout + r.stderr)
    s.check("and no escape sequence, off a terminal",
            "\x1b" not in r.stdout, repr(r.stdout[:200]))
    r = box.oneshot("help", "set")
    s.check("`einheit-f help set` lists", r.returncode == 0 and
            "set rule" in r.stdout, r.stdout + r.stderr)
    r = box.oneshot("help", "nosuch")
    s.check("`einheit-f help nosuch` fails", r.returncode != 0,
            r.stdout + r.stderr)
    s.check("and says where to start", "`help` alone" in r.stderr,
            r.stdout + r.stderr)
  finally:
    box.close()


def the_completion_hint_is_never_colour_eight(s):
  # The rest of the word, shown ahead of the cursor, was drawn in ANSI
  # colour 8, which is the background of Solarized dark: it was there
  # and nobody could see it.
  box = Sandbox()
  try:
    for term, want, why in (
        ("xterm-256color", "38;5;244", "the fixed mid grey"),
        ("xterm", "\x1b[0;4m", "the terminal's own foreground, "
                               "underlined")):
      cli = box.shell(term=term, env_extra={"COLORTERM": ""})
      try:
        raw = cli.send("show stat", 1.2)
        s.check(f"on {term} the hint is drawn (`us` after `show stat`)",
                "us" in plain(raw), repr(raw))
        s.check(f"in {why}", want in raw, repr(raw))
        s.check(f"and on {term} never in colour 8",
                "\x1b[0;90m" not in raw and "\x1b[90m" not in raw and
                "\x1b[0;1;30m" not in raw, repr(raw))
        cli.send("\x03")
      finally:
        cli.close(remove_home=False)
  finally:
    box.close()


def question_mark_answers_instead_of_refusing(s):
  # `?` answering "no matching command" was the second finding: the
  # one answer that reads as "you are using this wrong" at the moment
  # the operator is asking what the right way is.
  box = Sandbox()
  cli = box.shell()
  try:
    out = plain(cli.run("?"))
    s.check("`?` on its own answers", "no matching command" not in out,
            out)
    s.check("and lists commands", "show" in out, out)
    # One question, one answer: `?` with nothing typed is `help`.
    s.check("`?` on an empty line is the overview `help` prints",
            "Finding more" in out and "Apply and confirm" in out, out)
    cli.send("show ")
    mid = plain(cli.send("?", 1.2))
    s.check("`?` mid-line offers the next tokens",
            "status" in mid, mid)
    s.check("each on one line, in the words `help` uses for it",
            "The daemons, what is attached, what waits" in mid, mid)
    cli.send("\x03")
    cli.send("se")
    verbs = plain(cli.send("?", 1.2))
    s.check("a word more commands start with says how many there are",
            "commands, `help set`" in verbs, verbs)
    cli.send("\x03")
  finally:
    cli.close()
    box.close()


def width_is_honoured_rather_than_squeezed(s):
  # The third rehearsal finding: `--width` silently squeezing output.
  # Two halves, and both matter — a `--width` that is ignored gives a
  # wide terminal an 80-column table, and one that is honoured
  # silently gives a narrow terminal a table cut mid-cell, where a MAC
  # address clipped to sixteen characters still looks like a MAC
  # address.
  box = Sandbox()
  try:
    wide = box.oneshot("--width", "200", "show", "install")
    narrow = box.oneshot("--width", "40", "show", "install")
    w = max((len(x) for x in wide.stdout.splitlines()), default=0)
    n = max((len(x) for x in narrow.stdout.splitlines()), default=0)
    s.check("the command produced a table to measure",
            w > 0 and n > 0, wide.stdout + wide.stderr)
    # `show install` asks the machine it runs on what it has, so how
    # wide its table is depends on the machine: on one with f installed
    # there is a single short row, and "wider than 80" failed there for
    # a reason that had nothing to do with `--width`. What is the same
    # everywhere is that 200 columns hide nothing and 40 say what they
    # hid.
    s.check("--width 200 is used rather than falling back to 80",
            "hidden" not in wide.stdout, wide.stdout)
    s.check("--width 40 narrows the same table", n < w, narrow.stdout)
    s.check("and says what it left out", "hidden" in narrow.stdout,
            narrow.stdout)
    s.check("and stays inside the budget it was given", n <= 42,
            narrow.stdout)
  finally:
    box.close()


def a_narrow_terminal_says_it_clipped(s):
  # Dropping columns to fit is right; doing it silently is not.
  # Truncation the reader cannot see is indistinguishable from data.
  box = Sandbox()
  narrow = box.shell(cols=40, rows=40)
  wide = box.shell(cols=140, rows=40)
  try:
    tight = plain(narrow.run("show schema"))
    roomy = plain(wide.run("show schema"))
    n = max((len(x) for x in tight.splitlines()), default=0)
    w = max((len(x) for x in roomy.splitlines()), default=0)
    s.check("a 40-column terminal renders narrower than a 140-column "
            "one", n < w, f"{n} vs {w}")
    s.check("and says out loud that it clipped",
            "clipped" in tight, tight)
    s.check("while the wide one has nothing to apologise for",
            "clipped" not in roomy, roomy)
  finally:
    narrow.close(remove_home=False)
    wide.close(remove_home=False)
    box.close()


def ctrl_c_never_ends_the_session(s):
  box = Sandbox()
  cli = box.shell()
  try:
    cli.send("show sta")
    cli.send("\x03", 0.8)
    s.check("ctrl-c at the prompt leaves the shell alive", cli.alive())
    out = plain(cli.run("show status"))
    s.check("and the shell still answers", "daemon" in out, out)
  finally:
    cli.close()
    box.close()


def tab_completes_a_product_verb(s):
  box = Sandbox()
  cli = box.shell()
  try:
    cli.send("show ")
    out = plain(cli.send("\t", 1.2))
    s.check("TAB offers the product's show verbs",
            "status" in out and "policy" in out, out)
    cli.send("\x03")
  finally:
    cli.close()
    box.close()


# -- history on the product ------------------------------------------


def history_persists_and_is_searchable_on_this_product(s):
  box = Sandbox()
  try:
    home = os.path.join(box.root, "home")
    first = box.shell(home=home)
    first.run("show status")
    first.run("show policy")
    first.close(remove_home=False)

    second = box.shell(home=home)
    try:
      table = plain(second.run("history"))
      s.check("the previous session's commands are there",
              "show status" in table and "show policy" in table,
              table)
      second.send("\x12")
      found = second.send("polic", 1.2)
      s.check("Ctrl-R finds them", "show policy" in found, found)
      second.send("\x03")
      second.send("show")
      arrow = second.send("\x1b[A", 1.0)
      s.check("up-arrow after `show` stays on show commands",
              "show" in arrow, arrow)
      second.send("\x03")
    finally:
      second.close(remove_home=False)
  finally:
    box.close()


def a_secret_typed_at_this_shell_never_reaches_the_journal(s):
  # `f`'s schema declares no secret path today, so what is under test
  # here is the NET: an operator typing a credential at a verb that
  # does not exist is still an operator who typed a credential.
  box = Sandbox()
  cli = box.shell()
  try:
    cli.run(f"set radius password {SECRET}")
    cli.run(f"show status {SECRET}")  # control
    raw = cli.history_bytes(USER)
    s.check("the control string is in the file, so the search can "
            "fail", SECRET in raw, raw)
    lines = [ln for ln in raw.splitlines() if "radius" in ln]
    s.check("the credential line was recorded", len(lines) == 1, raw)
    if lines:
      s.check("and the credential itself is not in it",
              SECRET not in lines[0], lines[0])
      s.check("the marker took its place",
              "<redacted>" in lines[0], lines[0])
  finally:
    cli.close()
    box.close()


def a_ui_password_is_asked_for_unechoed_and_stored_hashed(s):
  # The web UI has no default account, so `set ui user` is the way in.
  # The password must never be an argument (it would be in the shell
  # history and `ps`); on a terminal it is asked twice, echo off.
  box = Sandbox()
  cli = box.shell()
  pw = "Pty-ui-pw-" + SECRET
  try:
    cli.flush()
    os.write(cli.fd, b"set ui user alice role admin\r")
    first = plain(cli.drain(8.0, expect="password for alice"))
    s.check("the verb asks for the password", "password for alice" in
            first, first)
    again = plain(cli.send(pw + "\r", 8.0, expect="again"))
    s.check("and asks for it again", "again" in again, again)
    done = plain(cli.send(pw + "\r", 15.0, until_prompt=True))
    s.check("then creates the account", "alice created" in done, done)
    screen = first + again + done
    s.check("the password never appeared on the terminal",
            pw not in screen, screen)
    path = os.path.join(box.root, "ui-users")
    text = open(path, encoding="utf-8").read() if os.path.exists(
        path) else ""
    s.check("the file holds an argon2id hash for alice",
            "alice:admin:$argon2id$" in text, text)
    s.check("and not the password", pw not in text, text)
    s.check("the file is mode 0640",
            os.path.exists(path) and
            (os.stat(path).st_mode & 0o777) == 0o640,
            oct(os.stat(path).st_mode) if os.path.exists(path) else "")
    raw = cli.history_bytes(USER)
    s.check("the history has the command but not the password",
            pw not in raw, raw)
    cli.flush()
    os.write(cli.fd, b"set ui user bob role viewer\r")
    cli.drain(8.0, expect="password for bob")
    cli.send("one password\r", 8.0, expect="again")
    bad = plain(cli.send("another one\r", 15.0, until_prompt=True))
    s.check("two different passwords are refused", "differ" in bad, bad)
    s.check("and create nothing", "bob" not in open(
        path, encoding="utf-8").read(), bad)
  finally:
    cli.close()
    box.close()


def the_explorer_opens_on_this_product(s):
  box = Sandbox()
  cli = box.shell()
  try:
    cli.run("show status")
    out = cli.send("history explore\r", 12.0,
                   expect="history —")
    s.check("the browser draws", "history —" in plain(out), out)
    s.check("and lists this shell's commands",
            "show status" in plain(out), out)
    cli.send("q", 1.5)
    s.check("q returns to the shell", cli.alive())
    after = plain(cli.run("show status"))
    s.check("which still answers", "daemon" in after, after)
  finally:
    cli.close()
    box.close()


def the_explorer_says_this_product_has_no_diff_verb(s):
  # `einheit-f` has no `show commit <id>`. Saying so is the honest
  # answer; sending the verb anyway would render the daemon's
  # "unknown command" where a diff belongs.
  box = Sandbox(with_confd=True)
  if box.confd is None:
    s.skip("explorer diff", box.confd_why)
    box.close()
    return
  cli = box.shell()
  try:
    applied = plain(cli.run("apply system"))
    s.check("the apply reports a revision", "revision" in applied,
            applied)
    cli.send("history explore\r", 12.0, expect="history —")
    cli.send("K", 1.2)
    out = plain(cli.send("d", 1.5))
    s.check("the diff pane says the verb does not exist here",
            "no per-commit diff verb" in out, out)
    cli.send("q", 1.5)
  finally:
    cli.close()
    box.close()


def the_commit_join_is_real_on_this_product(s):
  # The claim the whole feature rests on: the revision beside a
  # command is the one f-confd issued for THAT command. Checked
  # against f-confd's own listing rather than against a count.
  box = Sandbox(with_confd=True)
  if box.confd is None:
    s.skip("commit join", box.confd_why)
    box.close()
    return
  cli = box.shell()
  try:
    cli.run("apply system")
    cli.run("set address lan0 10.10.0.2/24")
    cli.run("apply system")
    table = plain(cli.run("history"))
    revs = []
    for line in table.splitlines():
      if "apply system" in line and "#" in line:
        revs.append(line.split("#")[1].split()[0])
    s.check("both applies carry a revision", len(revs) == 2, table)
    listing = plain(cli.run("show commits"))
    for rev in revs:
      s.check(f"revision {rev} is one f-confd actually recorded",
              rev in listing, listing)
    s.check("and the two applies are different revisions",
            len(set(revs)) == len(revs), table)
  finally:
    cli.close()
    box.close()


def with_no_confd_the_entry_says_no_revision_rather_than_none(s):
  # f-confd down. `apply system` still writes the units and says
  # plainly that nothing was recorded; the history entry must show
  # THAT rather than an empty commit column indistinguishable from a
  # command that could never produce one.
  box = Sandbox(with_confd=False)
  cli = box.shell()
  try:
    out = plain(cli.run("apply system"))
    s.check("the apply says no revision was recorded",
            "no revision was recorded" in out, out)
    table = plain(cli.run("history"))
    row = [ln for ln in table.splitlines() if "apply system" in ln]
    s.check("the entry exists", bool(row), table)
    if row:
      s.check("and it does not claim a revision",
              "#" not in row[0], row[0])
  finally:
    cli.close()
    box.close()


CASES = [
    help_lists_the_commands_this_box_has,
    help_is_one_screen_and_says_where_to_start,
    help_with_a_word_lists_what_starts_with_it,
    help_with_a_command_shows_its_page,
    help_with_a_word_nothing_starts_with_suggests,
    help_works_without_a_shell,
    the_completion_hint_is_never_colour_eight,
    question_mark_answers_instead_of_refusing,
    width_is_honoured_rather_than_squeezed,
    a_narrow_terminal_says_it_clipped,
    ctrl_c_never_ends_the_session,
    tab_completes_a_product_verb,
    history_persists_and_is_searchable_on_this_product,
    a_secret_typed_at_this_shell_never_reaches_the_journal,
    a_ui_password_is_asked_for_unechoed_and_stored_hashed,
    the_explorer_opens_on_this_product,
    the_explorer_says_this_product_has_no_diff_verb,
    the_commit_join_is_real_on_this_product,
    with_no_confd_the_entry_says_no_revision_rather_than_none,
]

if __name__ == "__main__":
  import role
  role.require_admin("einheit-f-pty")
  if len(sys.argv) > 1:
    BINARY = sys.argv[1]
  if len(sys.argv) > 2:
    CONFD = sys.argv[2]
  sys.exit(Suite("einheit-f-pty").run(CASES, BINARY))
