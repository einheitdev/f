#!/usr/bin/env python3
"""f-update: the box updates f when an admin says so, and goes back by
itself when nobody confirms.

An appliance has no shell for its owner to run `apt upgrade` in, and
an upgrade of a firewall is a change that can lock its owner out. So
an update here is a change like a policy change: it is asked for (the
CLI's `update apply`, the console's Settings, Updates), applied,
checked, and then it waits for a confirmation. If nobody confirms
within the window, or the check after the install fails, the box puts
back the version it had and the configuration it had.

  f-update status                 what is installed, available, pending
  f-update request VERB [VERSION] ask for one of: check, download,
                                  apply, confirm, rollback, channel
  f-update run                    do what was asked (f-update.service)
  f-update expire                 the confirm window ended
                                  (f-update-deadline.timer)
  f-update ensure-source          write the APT source for f's packages

Who runs what. `f-confd` is the door: the console and the CLI ask it,
it runs `f-update request`, which checks what it can and starts
`f-update.service`. That unit is the only place apt runs: f-confd is
sandboxed (no network, a read-only /usr), and the package's own
postinst restarts f-confd, which would kill an apt running under it.

What makes the way back independent of what was installed. Before the
install, this file and the installed version's .debs are copied to
/var/lib/f/update/keep, and a timer is written into /etc/systemd/system
that runs that copy at the deadline (and two minutes after every boot
while it exists). A new version whose f-confd, console or updater is
broken is rolled back by the old version's code.

State is on disk (state.json, history.jsonl), so the console, which the
update restarts, finds where things are when it comes back.
"""

import argparse
import datetime
import errno
import fcntl
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import time
import uuid

DEFAULT_REPOSITORY = "https://einheit.dev/repo"
DEFAULT_KEY = "/usr/share/keyrings/einheit-archive-keyring.asc"
CHANNELS = ("stable", "testing")
DEFAULT_CHANNEL = "stable"
DEFAULT_WINDOW_MIN = 10
MIN_WINDOW_MIN = 2
MAX_WINDOW_MIN = 60
# f's packages: what the source serves, what is held and kept. The
# first is the version of f a box has: the metapackage since 0.17 (it
# depends on the others at its own version), everything before.
PACKAGES = ("f-firewall", "f-firewall-core", "f-cli", "f-console",
            "f-appliance", "f-kubernetes")
META = PACKAGES[0]
# Every apt-get that takes dpkg's lock waits up to five minutes for it:
# a stock Debian box runs apt-daily and unattended-upgrades on timers,
# and an update that found the lock held failed and rolled back.
APT_LOCK_WAIT = ("-o", "DPkg::Lock::Timeout=300")
# The services an update may restart, in the order the postinst does.
# A unit that was active before must be active after.
UNITS = ("f-confd.service", "fd.service", "einheit-f-ui.service",
         "f-dnsmasq.service", "f-chrony.service")
# How long a health check waits for a box to settle, and how long a
# healthy box must stay healthy: a unit that starts and dies a few
# seconds later (Restart=on-failure) is active at the first look.
HEALTH_WAIT_S = 120
HEALTH_HOLD_S = 15
# The deadline that guards the install itself, before the window: a
# box that stops in the middle of apt is rolled back after this long.
INSTALL_GUARD_S = 30 * 60
HISTORY_KEEP = 200
BACKUPS_KEEP = 3
CHANGES_MOST = 6000
VERBS = ("check", "download", "apply", "confirm", "rollback", "channel")
BUSY = ("queued", "checking", "downloading", "applying", "rolling-back")

class Refused(Exception):
  """A request that is not carried out, for the reason given."""

# -- Debian versions ------------------------------------------------------

def _order(c):
  """dpkg's weight of one non-digit character; '' is the end."""
  if not c:
    return 0
  if c.isdigit():
    return 0
  if c.isalpha():
    return ord(c)
  if c == "~":
    return -1
  return ord(c) + 256

def _verrevcmp(a, b):
  """dpkg's comparison of one upstream version or revision."""
  i = j = 0
  while i < len(a) or j < len(b):
    first_diff = 0
    while ((i < len(a) and not a[i].isdigit()) or
           (j < len(b) and not b[j].isdigit())):
      ac = _order(a[i] if i < len(a) else "")
      bc = _order(b[j] if j < len(b) else "")
      if ac != bc:
        return ac - bc
      i += 1
      j += 1
    while i < len(a) and a[i] == "0":
      i += 1
    while j < len(b) and b[j] == "0":
      j += 1
    while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
      if not first_diff:
        first_diff = ord(a[i]) - ord(b[j])
      i += 1
      j += 1
    if i < len(a) and a[i].isdigit():
      return 1
    if j < len(b) and b[j].isdigit():
      return -1
    if first_diff:
      return first_diff
  return 0

def split_version(v):
  """(epoch, upstream, revision) of a Debian version."""
  epoch = 0
  if ":" in v:
    head, v = v.split(":", 1)
    epoch = int(head) if head.isdigit() else 0
  rev = ""
  if "-" in v:
    v, rev = v.rsplit("-", 1)
  return epoch, v, rev

def compare_versions(a, b):
  """-1, 0 or 1 as Debian orders the versions `a` and `b`."""
  ea, ua, ra = split_version(a)
  eb, ub, rb = split_version(b)
  if ea != eb:
    return -1 if ea < eb else 1
  r = _verrevcmp(ua, ub) or _verrevcmp(ra, rb)
  return (r > 0) - (r < 0)

def changelog_label(version):
  """The CHANGELOG.md section a package version is described in:
  `0.17.0` for 0.17.0-1, `Unreleased` for a 0.17.0~dev build."""
  upstream = split_version(version)[1]
  if "~" in upstream:
    return "Unreleased"
  return upstream

def changelog_section(text, version, most=CHANGES_MOST):
  """The `## [X.Y.Z]` section of a Keep a Changelog text that describes
  `version`, without its heading, at most `most` characters; '' when
  there is none."""
  label = changelog_label(version)
  heads = list(re.finditer(r"^## \[([^\]]+)\].*$", text, re.M))
  for i, m in enumerate(heads):
    if m.group(1) != label:
      continue
    end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
    body = text[m.end():end]
    refs = re.search(r"^\[[^\]]+\]:\s", body, re.M)
    if refs:
      body = body[:refs.start()]
    body = body.strip()
    if len(body) > most:
      cut = body.rfind("\n", 0, most)
      body = body[:cut if cut > 0 else most].rstrip() + "\n\n(cut short)"
    return body
  return ""

# -- apt's text ----------------------------------------------------------

def parse_policy(text, repository):
  """`apt-cache policy <pkg>`: (installed, [versions the repository
  serves])."""
  installed = ""
  versions = []
  current = None
  repo = repository.rstrip("/")
  for line in text.splitlines():
    m = re.match(r"^\s+Installed:\s+(\S+)", line)
    if m:
      installed = "" if m.group(1) == "(none)" else m.group(1)
      continue
    m = re.match(r"^\s*(?:\*\*\*)?\s+(\S+)\s+(-?\d+)\s*$", line)
    if m and not line.strip().startswith(("Installed", "Candidate")):
      current = m.group(1)
      continue
    m = re.match(r"^\s+-?\d+\s+(\S+)\s", line)
    if m and current and m.group(1).rstrip("/") == repo:
      if current not in versions:
        versions.append(current)
  return installed, versions

def parse_records(text):
  """apt-cache show's records: a list of {field: value}; a field's
  continuation lines joined with newlines, ' .' as an empty line."""
  records = []
  rec = {}
  field = None
  for line in text.splitlines():
    if not line.strip():
      if rec:
        records.append(rec)
      rec, field = {}, None
      continue
    if line[0] in " \t" and field:
      body = line[1:]
      rec[field] += "\n" + ("" if body.strip() == "." else body)
      continue
    if ":" in line:
      field, value = line.split(":", 1)
      rec[field] = value.strip()
  if rec:
    records.append(rec)
  return records

def count_security_updates(simulated):
  """How many lines of `apt-get -s upgrade` install from a security
  suite."""
  return sum(1 for line in simulated.splitlines()
             if line.startswith("Inst ") and "-security" in line)

# -- The box ------------------------------------------------------------

class Paths:
  """Every file this touches, under `root` (/ on a box)."""

  def __init__(self, root="/", state_dir=""):
    self.root = root
    self._state_dir = state_dir

  def at(self, path):
    """`path` (absolute) under the root."""
    return os.path.join(self.root, path.lstrip("/"))

  @property
  def state_dir(self):
    """Where the update's state, history, backups and kept copies are."""
    return self._state_dir or self.at("/var/lib/f/update")

  def state(self, name):
    """A file in the state directory."""
    return os.path.join(self.state_dir, name)

  @property
  def config(self):
    """The admin's settings: channel, repository, key, window."""
    return self.at("/etc/f/update.yaml")

  @property
  def sources(self):
    """The APT source for f's packages."""
    return self.at("/etc/apt/sources.list.d/einheit-f.sources")

  @property
  def apt_conf(self):
    """What keeps unattended-upgrades away from f's packages."""
    return self.at("/etc/apt/apt.conf.d/51einheit-f")

  @property
  def unit_dir(self):
    """Where the deadline's timer is written."""
    return self.at("/etc/systemd/system")

  @property
  def archives(self):
    """apt's cache of downloaded packages."""
    return self.at("/var/cache/apt/archives")

  @property
  def confd_state(self):
    """f-confd's durable state, which says whether a window is open."""
    return self.at("/var/lib/f/confd/confd.state")

  @property
  def compiled(self):
    """Where fd's bundles are, and `current`."""
    return self.at("/var/lib/f/compiled")

  @property
  def rules(self):
    """The policy fd runs: the file, or the policy directory (main.fw
    and one file per zone) when that is what the box has."""
    one = self.at("/etc/f/rules.fw")
    directory = self.at("/etc/f/policy")
    if not os.path.exists(one) and os.path.isdir(directory):
      return directory
    return one

  # What a backup holds: the configuration, and the state the console
  # and f-confd need to make sense of it.
  BACKUP = ("/etc/f", "/var/lib/f/ui", "/var/lib/f/confd")

class System:
  """What runs commands and reads the clock. Tests replace it."""

  def run(self, argv, timeout=600, env=None, cwd=None):
    """Run `argv`; (exit status, stdout and stderr)."""
    try:
      r = subprocess.run(argv, capture_output=True, text=True,
                         timeout=timeout, cwd=cwd, check=False,
                         env={**os.environ, "LC_ALL": "C",
                              **(env or {})})
    except FileNotFoundError:
      return 127, f"{argv[0]}: not found"
    except subprocess.TimeoutExpired:
      return 124, f"{argv[0]}: no answer in {timeout} s"
    return r.returncode, r.stdout + r.stderr

  def now(self):
    """Seconds since the epoch."""
    return time.time()

  def sleep(self, s):
    """Wait."""
    time.sleep(s)

  def https_status(self, host, port):
    """The status a GET of /login answers with, or None."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
      conn = http.client.HTTPSConnection(host, port, context=ctx,
                                         timeout=5)
      conn.request("GET", "/login")
      status = conn.getresponse().status
      conn.close()
      return status
    except (OSError, http.client.HTTPException, ssl.SSLError):
      return None

  def exe_inode(self, pid):
    """(device, inode) of a process's executable, or None."""
    try:
      st = os.stat(f"/proc/{pid}/exe")
      return st.st_dev, st.st_ino
    except OSError:
      return None

  def file_inode(self, path):
    """(device, inode) of a file, or None."""
    try:
      st = os.stat(path)
      return st.st_dev, st.st_ino
    except OSError:
      return None

def sha256_file(path):
  """The SHA-256 of a file, in hex."""
  h = hashlib.sha256()
  with open(path, "rb") as f:
    for block in iter(lambda: f.read(1 << 20), b""):
      h.update(block)
  return h.hexdigest()

def sha256_policy(path):
  """The SHA-256 of the policy: a file's, or for a policy directory of
  every .fw file in it with its name, so a changed or a new zone file
  is a different policy."""
  if not os.path.isdir(path):
    return sha256_file(path)
  h = hashlib.sha256()
  for root, _, names in sorted(os.walk(path)):
    for name in sorted(n for n in names if n.endswith(".fw")):
      full = os.path.join(root, name)
      h.update(os.path.relpath(full, path).encode() + b"\0")
      h.update(sha256_file(full).encode())
  return h.hexdigest()

def write_atomic(path, text, mode=0o644):
  """Write `text` to `path` by a rename, so a reader sees all or none."""
  os.makedirs(os.path.dirname(path), exist_ok=True)
  tmp = f"{path}.{os.getpid()}.tmp"
  with open(tmp, "w", encoding="utf-8") as f:
    f.write(text)
    f.flush()
    os.fsync(f.fileno())
  os.chmod(tmp, mode)
  os.replace(tmp, path)

def iso(ts):
  """A time as UTC ISO 8601, to the second."""
  return datetime.datetime.fromtimestamp(
    ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def load_config(path):
  """/etc/f/update.yaml, with every default filled in. A file that
  cannot be read is refused rather than guessed at: it names the key
  every package is trusted by."""
  cfg = {"channel": DEFAULT_CHANNEL, "repository": DEFAULT_REPOSITORY,
         "key": DEFAULT_KEY, "window": DEFAULT_WINDOW_MIN}
  if not os.path.exists(path):
    return cfg
  try:
    import yaml  # pylint: disable=import-outside-toplevel
    with open(path, encoding="utf-8") as f:
      doc = yaml.safe_load(f) or {}
  except Exception as e:  # pylint: disable=broad-except
    raise Refused(f"{path} cannot be read: {e}") from e
  if not isinstance(doc, dict):
    raise Refused(f"{path} is not a mapping")
  unknown = sorted(set(doc) - set(cfg))
  if unknown:
    raise Refused(f"{path}: unknown key(s) {', '.join(unknown)}; it may "
                  f"set {', '.join(sorted(cfg))}")
  cfg.update({k: v for k, v in doc.items() if v is not None})
  if cfg["channel"] not in CHANNELS:
    raise Refused(f"{path}: channel {cfg['channel']!r} is not one of "
                  f"{', '.join(CHANNELS)}")
  if not re.match(r"^https?://\S+$", str(cfg["repository"])):
    raise Refused(f"{path}: repository must be an http(s) URL")
  try:
    cfg["window"] = int(cfg["window"])
  except (TypeError, ValueError) as e:
    raise Refused(f"{path}: window must be a number of minutes") from e
  return cfg

def render_config(cfg):
  """update.yaml's text for `cfg`."""
  return (
    "# f's own updates (f-update). The channel is the admin's to choose\n"
    "# (`einheit-f update channel`); the repository and its key are\n"
    "# what every package is trusted by.\n"
    f"channel: {cfg['channel']}\n"
    f"repository: {cfg['repository']}\n"
    f"key: {cfg['key']}\n"
    f"window: {cfg['window']}\n")

def render_sources(cfg):
  """The deb822 APT source for f's packages."""
  return (
    "# f's own packages, written by f-update from /etc/f/update.yaml.\n"
    "# Signed-By pins the one key this source is trusted by: a Release\n"
    "# file signed by any other key, Debian's included, is refused.\n"
    "Types: deb\n"
    f"URIs: {cfg['repository']}\n"
    f"Suites: {cfg['channel']}\n"
    "Components: main\n"
    f"Signed-By: {cfg['key']}\n")

def render_apt_conf():
  """The apt.conf drop-in that keeps unattended-upgrades off f."""
  names = "; ".join(f'"{p}"' for p in PACKAGES)
  return (
    "// f-update: f is updated when an admin says so, with a confirm\n"
    "// window, never by unattended-upgrades.\n"
    f"Unattended-Upgrade::Package-Blacklist {{ {names}; }};\n")

def render_deadline_units(deadline_s, keep_script, state_dir):
  """(timer, service) unit text for the deadline. The service runs the
  kept copy of this file, not the installed one."""
  when = datetime.datetime.fromtimestamp(
    deadline_s, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
  timer = (
    "# Written by f-update while an update waits to be confirmed; gone\n"
    "# when it is confirmed or rolled back.\n"
    "[Unit]\n"
    "Description=f-update: the confirm window of an update ends\n\n"
    "[Timer]\n"
    f"OnCalendar={when}\n"
    "OnBootSec=2min\n"
    "AccuracySec=1s\n"
    "Persistent=true\n"
    "Unit=f-update-deadline.service\n\n"
    "[Install]\n"
    "WantedBy=timers.target\n")
  service = (
    "# Written by f-update: runs the updater of the version the box had\n"
    "# before the update, so a broken new version cannot keep itself.\n"
    "[Unit]\n"
    "Description=f-update: roll back an update nobody confirmed\n\n"
    "[Service]\n"
    "Type=oneshot\n"
    f"ExecStart=/usr/bin/python3 -I {keep_script} --state-dir "
    f"{state_dir} expire\n"
    "SyslogIdentifier=f-update\n")
  return timer, service

def parse_confd_pending(text):
  """f-confd's state file: (armed, deadline in ms, commit)."""
  for line in text.splitlines():
    parts = line.split()
    if parts and parts[0] == "PENDING" and len(parts) >= 5:
      try:
        return parts[1] == "1", int(parts[3]), int(parts[4])
      except ValueError:
        return False, 0, 0
  return False, 0, 0

def bundle_problems(before, fd, current, origin=lambda version: ""):
  """Whether fd runs the policy it ran before the update: [] when it
  does, else what is not as it was.

  The expectation is the bundle `current` named before the install.
  fd keeps `current` at the bundle that is attached (a reload stages it
  before the attach and commits it after; a fallback at a start
  repoints it), and a restarted fd loads it. It is not
  `last-known-good`, and it is not fd's own `bundle.running` alone: an
  older fd set that once, at its start, and a policy change made after
  (an editor apply, a split into zone files) left it naming the bundle
  fd had started with. A restarted fd then reported the bundle it
  really ran, and an update was rolled back for a change made and
  confirmed before it began. So the name fd reported before is also
  accepted, for an fd that was not restarted and still says it; a
  restarted fd that fell back to an older bundle says `degraded`.

  `before` is the snapshot taken before the install; `fd` is fd's
  status now; `current` is what `current` names now. A bundle fwd
  compiled again from the one that ran before, because the new version's
  fwl wrote other objects, is that bundle: the same policy text, which
  fwd checked before it loaded it. `origin(version)` is the bundle
  `version` was compiled again from, '' for none."""
  expected = before.get("current") or before.get("bundle") or ""
  if not expected:
    return []
  problems = []
  guard = fd.get("bundle") or {}
  running = guard.get("running", "")
  # fwd compiles the policy again at its start when the bundle was
  # compiled by another fwl (f/recompile.h), from the same text, and the
  # new bundle names the one it was compiled from (`recompiled-from`).
  # Followed back, a bundle is the one it was compiled again from: the
  # same policy, which fwd checked before it loaded it. On disk rather
  # than fwd's word, because the rollback restarts fwd more than once.

  def root(version):
    seen = set()
    while version and version not in seen:
      seen.add(version)
      back = origin(version)
      if not back:
        break
      version = back
    return version

  if before.get("current") and root(current) == root(before["current"]):
    current = before["current"]
  for b in (before.get("current"), before.get("bundle")):
    if b and running and root(running) == root(b):
      running = b
      break
  if before.get("current") and current != before["current"]:
    problems.append(f"{current or 'nothing'} is the bundle fd loads at its "
                    f"next start, not {expected}, the one it ran before "
                    "the update")
  accepted = {b for b in (before.get("current"), before.get("bundle")) if b}
  if running not in accepted:
    problems.append(f"fd runs bundle {running or 'none'}, not {expected}, "
                    "the one it ran before the update")
  if guard.get("degraded") and not before.get("degraded"):
    problems.append("fd fell back to another bundle: " +
                    (guard.get("reason") or "it does not say why"))
  if fd.get("policy_unconfirmed"):
    by = fd.get("policy_pending_by") or "somebody"
    problems.append(f"a policy change by {by} was applied during the update "
                    "and waits to be confirmed")
  return problems

def listen_addresses(ss_text, process="einheit-f-ui"):
  """(host, port) the console listens on for HTTPS, from `ss -Hltnp`:
  every address of the process but port 80, which only redirects."""
  out = []
  for line in ss_text.splitlines():
    if f'"{process}"' not in line:
      continue
    cols = line.split()
    if len(cols) < 4:
      continue
    local = cols[3]
    host, _, port = local.rpartition(":")
    host = host.strip("[]")
    if host == "*":
      host = "0.0.0.0"
    if port.isdigit() and port != "80":
      host = "127.0.0.1" if host == "0.0.0.0" else host
      out.append((host.split("%")[0], int(port)))
  return sorted(set(out))

# -- The updater ---------------------------------------------------------

class Updater:
  """The state machine: check, download, apply, confirm, rollback."""

  def __init__(self, paths=None, system=None, script=None, out=None):
    self.paths = paths or Paths()
    self.sys = system or System()
    self.script = script or os.path.abspath(__file__)
    # The journal, under the unit; never stdout, which is the answer
    # f-confd reads.
    self.out = out or sys.stderr
    self._lock = None

  # ---- state, history, the lock

  def log(self, line):
    """One line to the journal (the unit's stdout)."""
    print(f"f-update: {line}", file=self.out, flush=True)

  def read_state(self):
    """state.json, or an idle state."""
    try:
      with open(self.paths.state("state.json"), encoding="utf-8") as f:
        st = json.load(f)
        if isinstance(st, dict):
          return st
    except (OSError, ValueError):
      pass
    return {"phase": "idle"}

  def write_state(self, st):
    """state.json, atomically."""
    write_atomic(self.paths.state("state.json"),
                 json.dumps(st, indent=1, sort_keys=True) + "\n")

  def history(self, limit=20):
    """The newest history entries, newest first."""
    try:
      with open(self.paths.state("history.jsonl"), encoding="utf-8") as f:
        lines = f.read().splitlines()
    except OSError:
      return []
    out = []
    for line in reversed(lines[-limit:]):
      try:
        out.append(json.loads(line))
      except ValueError:
        continue
    return out

  def record(self, verb, outcome, message, by="", **extra):
    """Add an entry to the history and say it in the journal."""
    entry = {"at": iso(self.sys.now()), "at_s": int(self.sys.now()),
             "verb": verb, "outcome": outcome, "by": by,
             "message": message, **extra}
    path = self.paths.state("history.jsonl")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
      with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    except OSError:
      lines = []
    lines = (lines + [json.dumps(entry, sort_keys=True)])[-HISTORY_KEEP:]
    write_atomic(path, "\n".join(lines) + "\n")
    self.log(f"{verb}: {outcome}: {message}")
    return entry

  def lock(self, block):
    """Take the one lock an update holds. False when it is held and
    `block` is False."""
    os.makedirs(self.paths.state_dir, exist_ok=True)
    fd = os.open(self.paths.state("lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
      fcntl.flock(fd, fcntl.LOCK_EX | (0 if block else fcntl.LOCK_NB))
    except OSError as e:
      os.close(fd)
      if e.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
        return False
      raise
    self._lock = fd
    return True

  def unlock(self):
    """Give the lock back."""
    if self._lock is not None:
      os.close(self._lock)
      self._lock = None

  def set_phase(self, st, phase, step=""):
    """Move to `phase`, say so, and write it down."""
    st["phase"] = phase
    st["step"] = step
    st["step_at_s"] = int(self.sys.now())
    self.write_state(st)
    if step:
      self.log(step)

  # ---- facts about the box

  def config(self):
    """update.yaml with its defaults."""
    return load_config(self.paths.config)

  def feature_on(self):
    """(on, why not): the `updates` feature on this box."""
    rc, text = self.sys.run(["f-sysconf", "features", "--porcelain"],
                            timeout=20)
    if rc == 127:
      return True, ""
    for line in text.splitlines():
      parts = line.split()
      if parts and parts[0] == "updates":
        if parts[1] == "on":
          return True, ""
        return False, ("updates are turned off on this box "
                       "(/etc/f/features.yaml): the system's own apt "
                       "updates f here")
    return True, ""

  def installed(self, package=META):
    """The installed version of `package`, '' when it is not."""
    rc, text = self.sys.run(
      ["dpkg-query", "-W", "-f", "${Status}\t${Version}", package],
      timeout=30)
    if rc != 0 or "\t" not in text:
      return ""
    status, version = text.strip().split("\t", 1)
    return version if status.endswith(" installed") else ""

  def installed_versions(self):
    """{package: version} of f's packages on this box: f-firewall alone
    before 0.17, the metapackage and the packages it depends on after.
    f-firewall-core may be Debian's, at a revision of its own."""
    out = {}
    for package in PACKAGES:
      version = self.installed(package)
      if version:
        out[package] = version
    return out

  def target_packages(self, version):
    """The packages the repository has at `version`: what an update to
    it installs. f-firewall alone for a version from before 0.17, which
    takes the others' files back (they Break it, and apt removes them)."""
    found = [p for p in PACKAGES if p == META or self.record_of(version, p)]
    return found

  def fd_status(self):
    """fd's status as JSON, or None when it does not answer."""
    rc, text = self.sys.run(["fctl", "status"], timeout=15)
    if rc != 0:
      return None
    try:
      return json.loads(text.strip().splitlines()[-1])
    except (ValueError, IndexError):
      return None

  def pending_changes(self):
    """What is waiting to be confirmed: a policy change in fd, a
    network change in f-confd. An update refuses to start over either:
    a policy window lives in fd's memory, and restarting fd inside one
    would make an unconfirmed policy permanent."""
    reasons = []
    fd = self.fd_status()
    if fd and fd.get("policy_unconfirmed"):
      left = fd.get("policy_revert_in_s", "?")
      by = fd.get("policy_pending_by") or "somebody"
      reasons.append(
        f"a policy change by {by} is waiting to be confirmed (it reverts "
        f"in {left} s): confirm it or roll it back first "
        "(`einheit-f confirm` or `einheit-f rollback now`)")
    try:
      with open(self.paths.confd_state, encoding="utf-8") as f:
        armed, deadline_ms, commit = parse_confd_pending(f.read())
    except OSError:
      armed, deadline_ms, commit = False, 0, 0
    if armed:
      left = max(0, int(deadline_ms / 1000 - self.sys.now()))
      reasons.append(
        f"a network change (revision {commit}) is waiting to be confirmed "
        f"(it reverts in {left} s): confirm it or roll it back first "
        "(`einheit-f confirm system` or `einheit-f rollback system`)")
    return reasons

  def unit_active(self, unit):
    """True when systemd says `unit` is active."""
    rc, text = self.sys.run(["systemctl", "is-active", unit], timeout=20)
    return rc == 0 and text.strip() == "active"

  def main_pid(self, unit):
    """The unit's main process, 0 when none."""
    rc, text = self.sys.run(
      ["systemctl", "show", "-p", "MainPID", "--value", unit], timeout=20)
    try:
      return int(text.strip()) if rc == 0 else 0
    except ValueError:
      return 0

  def xdp_ports(self):
    """How many ports have an XDP program on them."""
    rc, text = self.sys.run(["ip", "-o", "link", "show"], timeout=20)
    if rc != 0:
      return 0
    return sum(1 for line in text.splitlines()
               if re.search(r"\bxdp(drv|generic|offload)?\b", line))

  def console_addresses(self):
    """Where the console answers HTTPS."""
    rc, text = self.sys.run(["ss", "-Hltnp"], timeout=20)
    return listen_addresses(text) if rc == 0 else []

  def confd_answers(self):
    """True when f-confd answers a request."""
    rc, _ = self.sys.run(
      ["einheit-f", "--format", "json", "show", "commits"], timeout=30)
    return rc == 0

  def current_bundle(self):
    """What `current` points at, '' when nothing."""
    try:
      return os.readlink(os.path.join(self.paths.compiled, "current"))
    except OSError:
      return ""

  def bundle_origin(self, version):
    """The bundle fwd compiled `version` again from, '' when none."""
    try:
      with open(os.path.join(self.paths.compiled, version,
                             "recompiled-from"), encoding="utf-8") as f:
        return f.read().strip()
    except (OSError, ValueError):
      return ""

  def snapshot(self):
    """What a healthy box looks like now, for the check afterwards."""
    fd = self.fd_status() or {}
    guard = fd.get("bundle") or {}
    try:
      rules = sha256_policy(self.paths.rules)
    except OSError:
      rules = ""
    return {
      "units": [u for u in UNITS if self.unit_active(u)],
      "fd_armed": self.sys.run(["fctl", "health", "-q"],
                               timeout=15)[0] == 0,
      "bundle": guard.get("running", ""),
      "degraded": bool(guard.get("degraded")),
      "current": self.current_bundle(),
      "xdp_ports": self.xdp_ports(),
      "rules": rules,
      "console": [list(a) for a in self.console_addresses()],
      "confd": self.confd_answers(),
    }

  def health_problems(self, before):
    """What is not as it was before, now: [] when the box is healthy."""
    problems = []
    for unit in before.get("units", []):
      if not self.unit_active(unit):
        state = self.sys.run(["systemctl", "is-active", unit],
                             timeout=20)[1].strip()
        # `failed` is systemd having given up (its start limit): no
        # wait makes it better, and the box is down meanwhile.
        problems.append(f"{unit} has failed" if state == "failed"
                        else f"{unit} is not active ({state})")
    if before.get("fd_armed"):
      if self.sys.run(["fctl", "health", "-q"], timeout=15)[0] != 0:
        problems.append("fd is not filtering (fctl health)")
      problems += bundle_problems(before, self.fd_status() or {},
                                  self.current_bundle(), self.bundle_origin)
      ports = self.xdp_ports()
      if ports < before.get("xdp_ports", 0):
        problems.append(f"the policy is on {ports} port(s), not "
                        f"{before['xdp_ports']}")
    try:
      rules = sha256_policy(self.paths.rules)
    except OSError:
      rules = ""
    if before.get("rules") and rules != before["rules"]:
      problems.append(f"{self.paths.rules} is not the policy it was")
    if before.get("confd") and not self.confd_answers():
      problems.append("f-confd does not answer")
    if before.get("console"):
      answered = any(self.sys.https_status(h, p) is not None
                     for h, p in self.console_addresses())
      if not answered:
        where = ", ".join(f"{h}:{p}" for h, p in before["console"])
        problems.append(f"the console does not answer HTTPS (it was on "
                        f"{where})")
    return problems

  def wait_healthy(self, before, wait_s=HEALTH_WAIT_S,
                   hold_s=HEALTH_HOLD_S):
    """The health check, asked until it passes or `wait_s` is up, and
    asked again after `hold_s`, which it must pass too; the problems of
    the last ask."""
    end = self.sys.now() + wait_s
    while True:
      problems = self.health_problems(before)
      if not problems:
        self.sys.sleep(hold_s)
        problems = self.health_problems(before)
        if not problems:
          return []
      if self.sys.now() >= end or any(p.endswith(" has failed")
                                      for p in problems):
        return problems
      self.sys.sleep(3)

  def restart_stale(self, allow_fd=True):
    """Restart each active unit whose running program is no longer the
    installed file: what makes the box run what was installed. The
    postinst restarts f-confd and the console; it does not restart fd,
    the datapath, on an upgrade. Here fd is restarted, because the
    admin asked for the new version and no policy window is open (that
    was refused before anything was installed). With `on_stop: detach`
    the policy is off the ports for a few seconds and the box does not
    forward meanwhile: it fails closed."""
    done = []
    # fd.service's program is /usr/bin/fwd since 0.17 and was
    # /usr/bin/fd before: going back to an older version, the one
    # installed is the old name, and the fd that runs the removed fwd
    # is restarted onto it.
    for unit, exes in (("f-confd.service", ("/usr/bin/f-confd",)),
                       ("fd.service", ("/usr/bin/fwd", "/usr/bin/fd")),
                       ("einheit-f-ui.service", ("/usr/bin/einheit-f-ui",))):
      if unit == "fd.service" and not allow_fd:
        continue
      pid = self.main_pid(unit)
      if not pid or not self.unit_active(unit):
        continue
      running = self.sys.exe_inode(pid)
      installed = next((i for i in (self.sys.file_inode(self.paths.at(e))
                                    for e in exes) if i is not None), None)
      if running is None or installed is None or running == installed:
        continue
      self.log(f"restarting {unit}: it runs a program that is no longer "
               "installed")
      self.sys.run(["systemctl", "restart", unit], timeout=120)
      done.append(unit)
    return done

  def security(self):
    """Debian's own updates on this box: whether unattended-upgrades
    installs them, when it last did, and how many wait."""
    rc, status = self.sys.run(
      ["dpkg-query", "-W", "-f", "${Status}", "unattended-upgrades"],
      timeout=30)
    installed = rc == 0 and status.strip().endswith(" installed")
    rc, dump = self.sys.run(["apt-config", "dump"], timeout=30)
    automatic = installed and bool(re.search(
      r'^APT::Periodic::Unattended-Upgrade "1";', dump, re.M))
    last = ""
    for stamp in ("/var/lib/apt/periodic/unattended-upgrades-stamp",
                  "/var/log/unattended-upgrades/unattended-upgrades.log"):
      try:
        last = iso(os.stat(self.paths.at(stamp)).st_mtime)
        break
      except OSError:
        continue
    rc, sim = self.sys.run(
      ["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=120)
    pending = count_security_updates(sim) if rc == 0 else None
    excluded = os.path.exists(self.paths.apt_conf)
    return {"unattended_installed": installed, "automatic": automatic,
            "last_run": last, "pending": pending, "f_excluded": excluded}

  # ---- the source

  def ensure_source(self, cfg=None):
    """Write the APT source, the unattended-upgrades exclusion and the
    hold; the list of what changed. Refused without the key."""
    cfg = cfg or self.config()
    key = self.paths.at(cfg["key"])
    if not os.path.exists(key):
      raise Refused(
        f"there is no repository key at {cfg['key']}: this build of f "
        "carries none, so nothing could be verified. Updates need a "
        "package built with the repository's key (deploy/apt/)")
    changed = []
    for path, text in ((self.paths.sources, render_sources(cfg)),
                       (self.paths.apt_conf, render_apt_conf())):
      try:
        with open(path, encoding="utf-8") as f:
          same = f.read() == text
      except OSError:
        same = False
      if not same:
        write_atomic(path, text)
        changed.append(path)
    self.hold_installed()
    return changed

  def hold_installed(self):
    """Hold every one of f's packages on the box, so that `apt upgrade`
    and unattended-upgrades leave f alone: an update of f is one with a
    confirm window. Done again after each install and confirm, since an
    update from before 0.17 was installed by an updater that knew only
    f-firewall."""
    for package in self.installed_versions():
      self.sys.run(["apt-mark", "hold", package], timeout=60)

  def apt_update(self):
    """apt-get update of f's source alone; the error, '' when none."""
    rc, text = self.sys.run(
      ["apt-get", "update", "-q", *APT_LOCK_WAIT,
       "-o", f"Dir::Etc::SourceList={self.paths.sources}",
       "-o", "Dir::Etc::SourceParts=-",
       "-o", "APT::Get::List-Cleanup=0"], timeout=600)
    if rc != 0:
      return text.strip().splitlines()[-1] if text.strip() else f"exit {rc}"
    bad = [line for line in text.splitlines()
           if line.startswith(("Err:", "W: GPG", "E:"))]
    return bad[0] if bad else ""

  def record_of(self, version, package=META):
    """apt's record of one version: Version, Size, SHA256, Changes."""
    rc, text = self.sys.run(["apt-cache", "show", f"{package}={version}"],
                            timeout=60)
    if rc != 0:
      return {}
    for rec in parse_records(text):
      if rec.get("Version") == version:
        return rec
    return {}

  def changes_from_deb(self, deb, version):
    """The changelog section for `version` in a downloaded package."""
    proc = subprocess.run(["dpkg-deb", "--fsys-tarfile", deb],
                          capture_output=True, check=False)
    if proc.returncode != 0:
      return ""
    try:
      with tarfile.open(fileobj=io.BytesIO(proc.stdout)) as tar:
        member = tar.extractfile(
          "./usr/share/doc/f-firewall/changelog")
        text = member.read().decode("utf-8", "replace") if member else ""
    except (KeyError, tarfile.TarError):
      return ""
    return changelog_section(text, version)

  # ---- requests (f-confd's door)

  def status(self):
    """Everything the CLI and the console show."""
    st = self.read_state()
    on, why_off = self.feature_on()
    try:
      cfg = self.config()
      config_error = ""
    except Refused as e:
      cfg = {"channel": DEFAULT_CHANNEL, "repository": DEFAULT_REPOSITORY,
             "key": DEFAULT_KEY, "window": DEFAULT_WINDOW_MIN}
      config_error = str(e)
    installed = self.installed()
    available = st.get("available")
    if available and installed and compare_versions(
        available.get("version", ""), installed) <= 0:
      available = None
    pending = st.get("pending")
    out = {
      "feature": on, "feature_off": why_off,
      "installed": installed, "channel": cfg["channel"],
      "channels": list(CHANNELS), "repository": cfg["repository"],
      "key": cfg["key"],
      "key_present": os.path.exists(self.paths.at(cfg["key"])),
      "source_written": os.path.exists(self.paths.sources),
      "window_min": cfg["window"], "config_error": config_error,
      "phase": st.get("phase", "idle"), "step": st.get("step", ""),
      "step_at_s": st.get("step_at_s", 0),
      "busy": st.get("phase", "idle") in BUSY,
      "request": st.get("request"),
      "last_check": st.get("last_check"),
      "available": available, "versions": st.get("versions", []),
      "downloaded": st.get("downloaded"),
      "pending": pending, "last": st.get("last"),
      "security": st.get("security"),
      "keep": st.get("keep"), "now_s": int(self.sys.now()),
      "history": self.history(),
    }
    if pending:
      out["pending"] = {**pending, "left_s": max(
        0, int(pending.get("deadline_s", 0) - self.sys.now()))}
    return out

  def unit_running(self):
    """True while f-update.service has work in hand."""
    rc, text = self.sys.run(["systemctl", "is-active", "f-update.service"],
                            timeout=20)
    return text.strip() in ("active", "activating", "reloading")

  def request(self, verb, version="", by="", window=0, channel=""):
    """Check what can be checked now, write the request down and start
    the worker. Raises Refused."""
    if verb not in VERBS:
      raise Refused(f"unknown verb {verb!r}: {', '.join(VERBS)}")
    on, why_off = self.feature_on()
    if not on:
      raise Refused(why_off)
    if not self.lock(block=False):
      raise Refused("an update is running now; `show update` says how "
                    "far it is")
    try:
      st = self.read_state()
      phase = st.get("phase", "idle")
      if phase in BUSY and self.unit_running():
        raise Refused(f"an update is running now ({phase}: "
                      f"{st.get('step', '')})")
      if phase in BUSY:
        # The worker is not running and left a busy phase behind: it
        # stopped in the middle (killed, or the box went down).
        if phase in ("applying", "rolling-back") and verb != "rollback":
          raise Refused(
            f"an update stopped while {phase} and was not finished; "
            "`update rollback` puts the previous version back (its "
            "deadline does the same by itself)")
        st["phase"] = "confirming" if st.get("pending") else "idle"
      cfg = self.config()
      if verb == "apply":
        if st.get("pending"):
          raise Refused("an update is waiting to be confirmed; confirm or "
                        "roll it back before another")
        reasons = self.pending_changes()
        if reasons:
          raise Refused("not now: " + "; ".join(reasons))
        installed = self.installed()
        target = version or (st.get("available") or {}).get("version", "")
        if not target:
          raise Refused("no newer version is known: run `update check` "
                        "first, or name the version")
        if installed and compare_versions(target, installed) == 0:
          raise Refused(f"{target} is the version installed")
        version = target
      elif verb == "download":
        version = version or (st.get("available") or {}).get("version", "")
        if not version:
          raise Refused("no newer version is known: run `update check` "
                        "first, or name the version")
      elif verb in ("confirm", "rollback"):
        if not st.get("pending") and not (
            verb == "rollback" and phase in ("applying", "rolling-back")):
          raise Refused("no update is waiting to be confirmed")
        if verb == "confirm" and st.get("phase") != "confirming":
          raise Refused("the update is not installed and checked yet; "
                        "it can be confirmed once it is")
      elif verb == "channel":
        if channel not in CHANNELS:
          raise Refused(f"a channel is one of {', '.join(CHANNELS)}")
      if window:
        if not MIN_WINDOW_MIN <= window <= MAX_WINDOW_MIN:
          raise Refused(f"a window is {MIN_WINDOW_MIN} to {MAX_WINDOW_MIN} "
                        "minutes")
      req = {"id": uuid.uuid4().hex[:12], "verb": verb, "version": version,
             "by": by, "at_s": int(self.sys.now()),
             "window": window or cfg["window"], "channel": channel}
      write_atomic(self.paths.state("request.json"), json.dumps(req) + "\n")
      st["request"] = req
      self.set_phase(st, "queued", f"{verb} asked for by {by or 'root'}")
    finally:
      self.unlock()
    rc, text = self.sys.run(
      ["systemctl", "start", "--no-block", "f-update.service"], timeout=30)
    if rc != 0:
      self.lock(block=True)
      try:
        st = self.read_state()
        st["phase"] = "confirming" if st.get("pending") else "idle"
        self.write_state(st)
      finally:
        self.unlock()
      raise Refused(f"f-update.service did not start: {text.strip()}")
    return {"ok": True, "id": req["id"], "verb": verb, "version": version,
            "message": f"{verb} started"}

  # ---- the worker

  def run(self):
    """Do the request on disk (f-update.service)."""
    self.lock(block=True)
    try:
      try:
        with open(self.paths.state("request.json"), encoding="utf-8") as f:
          req = json.load(f)
      except (OSError, ValueError):
        return {"ok": True, "message": "nothing was asked for"}
      os.unlink(self.paths.state("request.json"))
      st = self.read_state()
      handler = {"check": self.do_check, "download": self.do_download,
                 "apply": self.do_apply, "confirm": self.do_confirm,
                 "rollback": self.do_rollback_request,
                 "channel": self.do_channel}[req["verb"]]
      try:
        result = handler(st, req)
      except Exception as e:  # pylint: disable=broad-except
        st = self.read_state()
        if not isinstance(e, Refused) and st.get("pending") and \
            st["pending"].get("installed") and \
            st.get("phase") != "rolling-back":
          # Something this file did not foresee, after the install:
          # the way back is still there, and is taken.
          return self.rollback(st, f"the update stopped: {e!r}",
                               req.get("by", ""))
        if not isinstance(e, Refused):
          e = Refused(f"{type(e).__name__}: {e}")
        st["phase"] = "confirming" if st.get("pending") and \
          st["pending"].get("checked_s") else "idle"
        if st["phase"] == "idle" and st.get("pending") and \
            not st["pending"].get("installed"):
          # Refused before the install: nothing to go back from.
          st["pending"] = None
          self.disarm_deadline()
        st["step"] = ""
        st["last"] = {"verb": req["verb"], "outcome": "refused",
                      "message": str(e), "at_s": int(self.sys.now()),
                      "by": req.get("by", "")}
        self.write_state(st)
        self.record(req["verb"], "refused", str(e), req.get("by", ""))
        return {"ok": False, "error": str(e)}
      return result
    finally:
      self.unlock()

  def finish(self, st, verb, outcome, message, by="", **extra):
    """Leave a verb: the phase it ends in, its outcome, the history."""
    st["phase"] = "confirming" if st.get("pending") else "idle"
    st["step"] = ""
    st["request"] = None
    st["last"] = {"verb": verb, "outcome": outcome, "message": message,
                  "at_s": int(self.sys.now()), "by": by, **extra}
    self.write_state(st)
    self.record(verb, outcome, message, by, **extra)
    return {"ok": outcome in ("ok", "confirmed", "installed"),
            "outcome": outcome, "message": message}

  def do_channel(self, st, req):
    """Change the channel, and look at it."""
    cfg = self.config()
    cfg["channel"] = req["channel"]
    write_atomic(self.paths.config, render_config(cfg))
    st["available"] = None
    self.record("channel", "ok", f"channel is {req['channel']}",
                req.get("by", ""))
    return self.do_check(st, {**req, "verb": "check"})

  def do_check(self, st, req):
    """apt update of f's source; what is newer than what is installed."""
    by = req.get("by", "")
    self.set_phase(st, "checking", "updating the index of f's packages")
    cfg = self.config()
    self.ensure_source(cfg)
    error = self.apt_update()
    st["security"] = self.security()
    now = int(self.sys.now())
    if error:
      st["last_check"] = {"at_s": now, "ok": False, "error": error}
      return self.finish(st, "check", "failed", error, by)
    installed = self.installed()
    _, versions = parse_policy(
      self.sys.run(["apt-cache", "policy", META], timeout=60)[1],
      cfg["repository"])
    newer = sorted((v for v in versions
                    if not installed or compare_versions(v, installed) > 0),
                   key=_VersionKey, reverse=True)
    st["versions"] = sorted(versions, key=_VersionKey, reverse=True)
    st["last_check"] = {"at_s": now, "ok": True, "error": ""}
    if not newer:
      st["available"] = None
      return self.finish(st, "check", "ok",
                         f"{installed or 'nothing'} is the newest in "
                         f"{cfg['channel']}", by)
    best = newer[0]
    rec = self.record_of(best)
    st["available"] = {"version": best,
                       "size": int(rec.get("Size", "0") or 0),
                       "changes": rec.get("Changes", "").strip(),
                       "sha256": rec.get("SHA256", "")}
    return self.finish(st, "check", "ok",
                       f"{best} is available ({installed} is installed)",
                       by, version=best)

  def find_archive(self, version, package=META):
    """The .deb of `package` at `version` in apt's cache, or ''."""
    try:
      names = os.listdir(self.paths.archives)
    except OSError:
      return ""
    for name in sorted(names):
      if not (name.startswith(package + "_") and name.endswith(".deb")):
        continue
      path = os.path.join(self.paths.archives, name)
      rc, text = self.sys.run(["dpkg-deb", "-f", path, "Version"],
                              timeout=30)
      if rc == 0 and text.strip() == version:
        return path
    return ""

  def download(self, st, version):
    """Fetch `version` of each of f's packages the repository has into
    apt's cache and hold each to the index's SHA-256; the metapackage's
    path."""
    self.set_phase(st, st["phase"], f"downloading {version}")
    packages = self.target_packages(version)
    rc, text = self.sys.run(
      ["apt-get", "install", "-d", "-y", "-q", *APT_LOCK_WAIT,
       "--allow-downgrades",
       "--allow-change-held-packages",
       *[f"{p}={version}" for p in packages]],
      timeout=1800, env={"DEBIAN_FRONTEND": "noninteractive"})
    if rc != 0:
      raise Refused(f"the download of {version} failed: "
                    f"{text.strip().splitlines()[-1] if text.strip() else rc}")
    paths = {}
    for package in packages:
      path = self.find_archive(version, package)
      if not path:
        raise Refused(f"apt says it downloaded {package} {version} and its "
                      "cache has no such package")
      want = self.record_of(version, package).get("SHA256", "")
      got = sha256_file(path)
      if want and got != want:
        raise Refused(f"{os.path.basename(path)} is not the package the "
                      f"signed index names (SHA-256 {got}, not {want})")
      paths[package] = path
    path = paths[META]
    st["downloaded"] = {"version": version, "path": path,
                        "sha256": sha256_file(path), "paths": paths}
    if st.get("available") and st["available"].get("version") == version \
        and not st["available"].get("changes"):
      st["available"]["changes"] = self.changes_from_deb(path, version)
    return path

  def do_download(self, st, req):
    """The download verb."""
    self.set_phase(st, "downloading", f"downloading {req['version']}")
    self.download(st, req["version"])
    return self.finish(st, "download", "ok",
                       f"{req['version']} is downloaded and matches the "
                       "signed index", req.get("by", ""),
                       version=req["version"])

  def keep_installed(self, version):
    """A copy of the .deb of every one of f's packages installed now in
    keep/, for the way back; their paths, the metapackage's (at
    `version`) first. apt's cache can be cleaned, so these are copies of
    their own. Raises Refused when there is no way to get one."""
    versions = self.installed_versions()
    versions[META] = version
    paths = [self.keep_one(package, versions[package])
             for package in PACKAGES if package in versions]
    # Exactly one way back: older copies go.
    names = {os.path.basename(p) for p in paths}
    keep = self.paths.state("keep")
    for cand in os.listdir(keep):
      if cand.endswith(".deb") and cand not in names:
        os.unlink(os.path.join(keep, cand))
    return paths

  def keep_one(self, package, version):
    """keep/'s copy of one package at one version; its path."""
    keep = self.paths.state("keep")
    os.makedirs(keep, exist_ok=True)
    name = f"{package}_{version.replace(':', '%3a')}.deb"
    path = os.path.join(keep, name)
    if os.path.exists(path) and self.sys.run(
        ["dpkg-deb", "-f", path, "Version"], timeout=30)[1].strip() \
        == version:
      return path
    found = self.find_archive(version, package)
    if not found:
      self.sys.run(["apt-get", "download", "-q", f"{package}={version}"],
                   timeout=1800, cwd=keep)
      for cand in os.listdir(keep):
        full = os.path.join(keep, cand)
        if cand.startswith(package + "_") and cand.endswith(".deb") and \
            full != path and self.sys.run(
              ["dpkg-deb", "-f", full, "Version"],
              timeout=30)[1].strip() == version:
          os.replace(full, path)
          found = path
          break
    if not found:
      raise Refused(
        f"there would be no way back: the package {package} of the "
        f"installed version {version} is neither on this box nor in the "
        "repository")
    if found != path:
      shutil.copy2(found, path)
    return path

  def backup(self, ident):
    """A tar of the configuration and the console's and f-confd's
    state; its path."""
    out = self.paths.state(f"backups/{ident}.tar.gz")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with tarfile.open(out, "w:gz") as tar:
      for top in Paths.BACKUP:
        src = self.paths.at(top)
        if os.path.isdir(src):
          tar.add(src, arcname=top.lstrip("/"), recursive=True,
                  filter=_no_sockets)
    names = sorted(os.listdir(os.path.dirname(out)))
    for old in names[:-BACKUPS_KEEP]:
      if self.paths.state(f"backups/{old}") != out:
        os.unlink(self.paths.state(f"backups/{old}"))
    return out

  def restore(self, archive):
    """Put the backup's trees back exactly: changed files rewritten,
    files it does not have removed. The list of what differed."""
    changed = []
    with tarfile.open(archive, "r:gz") as tar:
      members = {m.name: m for m in tar.getmembers()}
      for top in Paths.BACKUP:
        rel_top = top.lstrip("/")
        live = self.paths.at(top)
        if not os.path.isdir(live):
          continue
        for dirpath, dirnames, filenames in os.walk(live, topdown=False):
          for name in filenames + dirnames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, self.paths.root)
            if rel.startswith(rel_top) and rel not in members:
              changed.append("/" + rel)
              if os.path.isdir(full) and not os.path.islink(full):
                shutil.rmtree(full)
              else:
                os.unlink(full)
      # Only what differs is written. A file rewritten with the same
      # bytes still has a new mtime, and fwd's watcher takes a policy
      # file's new mtime for a change: it compiled the policy again
      # and moved `current` under the check that compares it.
      differ = []
      for name, m in members.items():
        full = os.path.join(self.paths.root, name)
        if m.isfile():
          data = tar.extractfile(m).read()
          try:
            with open(full, "rb") as f:
              same = f.read() == data
          except OSError:
            same = False
          if same:
            continue
          changed.append("/" + name)
          differ.append(m)
        elif not os.path.lexists(full):
          differ.append(m)
      kw = {"filter": "tar"} if sys.version_info >= (3, 12) else {}
      tar.extractall(self.paths.root, members=differ,
                     **kw)  # nosec: our own archive
    return changed

  def arm_deadline(self, deadline_s):
    """Write and start the timer that rolls back at `deadline_s`."""
    keep_script = self.paths.state("keep/f-update")
    timer, service = render_deadline_units(
      deadline_s, "/" + os.path.relpath(keep_script, self.paths.root),
      "/" + os.path.relpath(self.paths.state_dir, self.paths.root))
    write_atomic(os.path.join(self.paths.unit_dir,
                              "f-update-deadline.timer"), timer)
    write_atomic(os.path.join(self.paths.unit_dir,
                              "f-update-deadline.service"), service)
    self.sys.run(["systemctl", "daemon-reload"], timeout=120)
    self.sys.run(["systemctl", "enable", "f-update-deadline.timer"],
                 timeout=60)
    self.sys.run(["systemctl", "restart", "f-update-deadline.timer"],
                 timeout=60)

  def disarm_deadline(self):
    """Remove the timer."""
    self.sys.run(["systemctl", "disable", "--now",
                  "f-update-deadline.timer"], timeout=60)
    for name in ("f-update-deadline.timer", "f-update-deadline.service"):
      try:
        os.unlink(os.path.join(self.paths.unit_dir, name))
      except OSError:
        pass
    self.sys.run(["systemctl", "daemon-reload"], timeout=120)

  def install(self, what):
    """apt-get install of versions (`package=version`) or .deb files,
    one or a list, in one transaction; the output. A package of the
    other shape goes in the same run: the packages of 0.17 and after
    Break an f-firewall from before, so going back to one removes them,
    and going forward takes its files over."""
    what = [what] if isinstance(what, str) else list(what)
    rc, text = self.sys.run(
      ["apt-get", "install", "-y", "-q", *APT_LOCK_WAIT,
       "--allow-downgrades",
       "--allow-change-held-packages",
       "-o", "Dpkg::Options::=--force-confold",
       "-o", "Dpkg::Options::=--force-confdef", *what],
      timeout=1800, env={"DEBIAN_FRONTEND": "noninteractive"})
    for line in text.splitlines():
      if line.startswith((*(f"{p}:" for p in PACKAGES), "Setting up",
                          "Unpacking", "Removing", "E:")):
        self.log(f"apt: {line}")
    if rc != 0:
      raise Refused(text.strip().splitlines()[-1] if text.strip()
                    else f"apt-get exit {rc}")
    self.hold_installed()
    return text

  def do_apply(self, st, req):
    """Back up, install, check, and open the confirm window; or roll
    back when the check fails."""
    by = req.get("by", "")
    target = req["version"]
    self.set_phase(st, "applying", f"preparing the update to {target}")
    reasons = self.pending_changes()
    if reasons:
      raise Refused("not now: " + "; ".join(reasons))
    installed = self.installed()
    if not installed:
      raise Refused("f-firewall is not installed as a package on this box")
    keep_debs = self.keep_installed(installed)
    keep_script = self.paths.state("keep/f-update")
    shutil.copy2(self.script, keep_script)
    os.chmod(keep_script, 0o755)
    got = st.get("downloaded") or {}
    paths = got.get("paths") or {META: got.get("path", "")}
    if got.get("version") != target or \
        not all(os.path.exists(p) for p in paths.values()):
      self.download(st, target)
    ident = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.sys.now()))
    self.set_phase(st, "applying", "taking a backup of /etc/f")
    archive = self.backup(ident)
    before = self.snapshot()
    window_s = int(req.get("window") or DEFAULT_WINDOW_MIN) * 60
    st["pending"] = {
      "from": installed, "to": target, "by": by, "backup": archive,
      "keep": keep_debs, "before": before, "window_s": window_s,
      "applied_s": int(self.sys.now()),
      "deadline_s": int(self.sys.now()) + INSTALL_GUARD_S,
      "installed": False,
      # This updater's check accepts a bundle fwd compiled again from
      # the one that ran before (bundle_problems), so the new fwd may
      # do it at once, inside the window. Without it fwd waits for the
      # confirm, for an updater that would roll the update back.
      "recompile": True}
    self.set_phase(st, "applying", f"installing {target}")
    self.arm_deadline(st["pending"]["deadline_s"])
    self.record("apply", "started", f"{installed} to {target}", by,
                version=target)
    try:
      self.install([f"{p}={target}"
                    for p in self.target_packages(target)])
    except Refused as e:
      return self.rollback(st, f"the install failed: {e}", by)
    st["pending"]["installed"] = True
    self.set_phase(st, "applying", "restarting what runs the old version")
    self.restart_stale(allow_fd=not self.pending_changes())
    self.set_phase(st, "applying", "checking the box")
    problems = self.wait_healthy(before)
    if problems:
      return self.rollback(
        st, "the check after the install failed: " + "; ".join(problems),
        by)
    now = int(self.sys.now())
    st["pending"]["deadline_s"] = now + window_s
    st["pending"]["checked_s"] = now
    st["downloaded"] = None
    self.arm_deadline(st["pending"]["deadline_s"])
    return self.finish(
      st, "apply", "installed",
      f"{target} is installed and the box is healthy; it goes back to "
      f"{installed} at {iso(st['pending']['deadline_s'])} unless confirmed",
      by, version=target)

  def do_confirm(self, st, req):
    """Keep the update: the window closes and its package becomes the
    way back for the next one."""
    by = req.get("by", "")
    pending = st.get("pending")
    if not pending or st.get("phase") not in ("confirming", "queued"):
      raise Refused("no update is waiting to be confirmed")
    self.disarm_deadline()
    self.hold_installed()
    try:
      self.keep_installed(pending["to"])
    except Refused as e:
      self.log(f"the confirmed version has no kept copy yet: {e}")
    st["pending"] = None
    st["available"] = None
    out = self.finish(st, "confirm", "confirmed",
                      f"{pending['to']} is kept (it was {pending['from']})",
                      by, version=pending["to"])
    self.upgrade_policy()
    return out

  def upgrade_policy(self):
    """What fd.service's start does to a policy an older firstboot
    wrote (`fwl upgrade-policy`), and skips while an update waits to be
    confirmed, since the check after the install holds the policy to
    the one it was: once it is kept, here. fwd's watcher compiles the
    rewritten policy, as any change to it."""
    rc, text = self.sys.run(
      ["fwl", "upgrade-policy", "--config", self.paths.at("/etc/f/fd.yaml"),
       "--update-state", self.paths.state("state.json")], timeout=120)
    for line in text.splitlines():
      if line.strip():
        self.log(line)
    if rc not in (0, 1):
      self.log(f"fwl upgrade-policy: exit {rc}")

  def do_rollback_request(self, st, req):
    """`update rollback`: an admin asks for the way back now."""
    if not st.get("pending"):
      raise Refused("no update is waiting to be confirmed")
    who = req.get("by", "") or "root"
    return self.rollback(st, f"{who} asked for it", req.get("by", ""))

  def clear_failed_attempts(self, since_s):
    """Remove fd's bundle-guard record (`.load-attempt.json`) when every
    start it counts was made since `since_s`, the moment the update
    began; whether it was removed.

    Those starts were the new version's. The guard quarantines a bundle
    that a fwd started twice without attaching, and the version going
    back loads the same bundle: left in place, the record from the
    failed forward attempt made the rollback fail too, on a bundle the
    old version had run until minutes before. A record older than the
    update is the box's own and is left alone."""
    path = os.path.join(self.paths.compiled, ".load-attempt.json")
    try:
      with open(path, encoding="utf-8") as f:
        rec = json.load(f)
    except (OSError, ValueError):
      return False
    first = rec.get("first_s") if isinstance(rec, dict) else None
    if not isinstance(first, int) or first < int(since_s or 0):
      return False
    try:
      os.unlink(path)
    except OSError as e:
      self.log(f"fd's bundle guard record could not be removed: {e}")
      return False
    self.log(
      f"cleared fd's bundle guard record: {rec.get('attempts', 0)} failed "
      f"start(s) of bundle {rec.get('version', '?')} during the update "
      f"({rec.get('last_error') or 'no reason recorded'}); the version "
      "going back gets its own")
    return True

  def rollback(self, st, reason, by=""):
    """Put back the version the box had and the configuration it had,
    and check the box against how it was before."""
    pending = st["pending"]
    self.set_phase(st, "rolling-back",
                   f"going back to {pending['from']}: {reason}")
    self.record("rollback", "started", reason, by, version=pending["from"])
    errors = []
    if self.installed() != pending["from"]:
      # A list since 0.17; one path when an older updater wrote it.
      keep = pending["keep"]
      try:
        self.install([keep] if isinstance(keep, str) else keep)
      except Refused as e:
        errors.append(f"the old package did not install: {e}")
    before = pending.get("before") or {}
    stopped = []
    for unit in ("einheit-f-ui.service", "f-confd.service"):
      if self.unit_active(unit):
        self.sys.run(["systemctl", "stop", unit], timeout=120)
        stopped.append(unit)
    self.set_phase(st, "rolling-back", "putting /etc/f back as it was")
    changed = []
    try:
      changed = self.restore(pending["backup"])
    except (OSError, tarfile.TarError) as e:
      errors.append(f"the backup was not restored: {e}")
    restart_fd = False
    if before.get("current") and self.current_bundle() != before["current"]:
      link = os.path.join(self.paths.compiled, "current")
      tmp = link + ".f-update"
      os.symlink(before["current"], tmp)
      os.replace(tmp, link)
      restart_fd = True
    if "/etc/f/fd.yaml" in changed:
      restart_fd = True
    # Before fd is started again: the version going back must not
    # find its bundle quarantined by what the new one did.
    self.clear_failed_attempts(pending.get("applied_s", 0))
    for unit in reversed(stopped):
      self.sys.run(["systemctl", "start", unit], timeout=120)
    self.restart_stale()
    if restart_fd and "fd.service" in before.get("units", []):
      self.log("restarting fd: its configuration was put back")
      self.sys.run(["systemctl", "restart", "fd.service"], timeout=120)
    # What ran before and does not now: a unit the new version broke
    # has hit its start limit and stays down until it is started again.
    for unit in before.get("units", []):
      if not self.unit_active(unit):
        self.log(f"starting {unit} again: it ran before the update")
        self.sys.run(["systemctl", "reset-failed", unit], timeout=60)
        self.sys.run(["systemctl", "restart", unit], timeout=120)
    self.set_phase(st, "rolling-back", "checking the box")
    problems = self.wait_healthy(before)
    self.disarm_deadline()
    st["pending"] = None
    st["downloaded"] = None
    now_installed = self.installed()
    if now_installed != pending["from"]:
      errors.append(f"{now_installed or 'nothing'} is installed, not "
                    f"{pending['from']}")
    if errors or problems:
      return self.finish(
        st, "rollback", "rollback-failed",
        f"going back to {pending['from']} ({reason}) did not end "
        f"healthy: {'; '.join(errors + problems)}", by,
        version=pending["from"], reason=reason)
    return self.finish(
      st, "rollback", "rolled-back",
      f"{pending['to']} was rolled back to {pending['from']} ({reason}); "
      f"{len(changed)} file(s) of the configuration put back", by,
      version=pending["from"], reason=reason)

  def expire(self):
    """The deadline's timer: roll back an update nobody confirmed. Run
    from the kept copy of the updater that installed it."""
    if not self.lock(block=False):
      # The worker holds the lock. Past the install's own guard it is
      # stuck, and is stopped so that the way back can be taken.
      st = self.read_state()
      pending = st.get("pending") or {}
      if pending and self.sys.now() >= pending.get("deadline_s", 0):
        self.log("the update is still running past its deadline; "
                 "stopping it")
        self.sys.run(["systemctl", "stop", "f-update.service"],
                     timeout=120)
      self.lock(block=True)
    try:
      st = self.read_state()
      pending = st.get("pending")
      if not pending:
        self.disarm_deadline()
        return {"ok": True, "message": "nothing is waiting"}
      left = pending.get("deadline_s", 0) - self.sys.now()
      if left > 0:
        return {"ok": True, "message": f"{int(left)} s left"}
      minutes = pending.get("window_s", 0) // 60
      if pending.get("installed") and pending.get("checked_s"):
        reason = f"nobody confirmed it within {minutes} minutes"
      else:
        reason = "the update did not finish before its deadline"
      return self.rollback(st, reason, "")
    finally:
      self.unlock()

class _VersionKey:
  """A sort key that orders Debian versions."""

  def __init__(self, v):
    self.v = v

  def __lt__(self, other):
    return compare_versions(self.v, other.v) < 0

def _no_sockets(info):
  """tar filter: sockets and devices are no part of a backup."""
  return info if (info.isfile() or info.isdir() or info.issym()) else None

def _text(result):
  """A result in a line or two, for a terminal."""
  if "error" in result:
    return f"refused: {result['error']}"
  return result.get("message", json.dumps(result))

def main(argv=None):
  """Parse the command line and do what it names."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--json", action="store_true", help="answer in JSON")
  ap.add_argument("--root", default="/", help=argparse.SUPPRESS)
  ap.add_argument("--state-dir", default="", help=argparse.SUPPRESS)
  sub = ap.add_subparsers(dest="what", required=True)
  sub.add_parser("status", help="what is installed, available, pending")
  req = sub.add_parser("request", help="ask for an update verb")
  req.add_argument("verb", choices=VERBS)
  req.add_argument("version", nargs="?", default="")
  req.add_argument("--by", default="")
  req.add_argument("--window", type=int, default=0,
                   help="minutes to confirm an apply in")
  sub.add_parser("run", help="do what was asked (f-update.service)")
  sub.add_parser("expire", help="the confirm window ended")
  sub.add_parser("ensure-source", help="write the APT source")
  args = ap.parse_args(argv)
  updater = Updater(Paths(args.root, args.state_dir))
  try:
    if args.what == "status":
      result = updater.status()
    elif args.what == "request":
      channel = args.version if args.verb == "channel" else ""
      version = "" if args.verb == "channel" else args.version
      result = updater.request(args.verb, version, args.by, args.window,
                               channel)
    elif args.what == "run":
      result = updater.run()
    elif args.what == "expire":
      result = updater.expire()
    else:
      result = {"ok": True, "changed": updater.ensure_source()}
  except Refused as e:
    result = {"ok": False, "error": str(e)}
  if args.json:
    print(json.dumps(result, sort_keys=True))
  else:
    print(_text(result) if args.what != "status"
          else json.dumps(result, indent=1, sort_keys=True))
  return 0 if result.get("ok", True) else 1

if __name__ == "__main__":
  sys.exit(main())
