#!/usr/bin/env python3
"""f-history: the box's configuration as a git repository, one commit for
every change that was applied and confirmed, pushed where the admin says.

  f-history status                 the repository, the remote, the push
  f-history log [--limit N]        the commits, newest first
  f-history show REV               one commit with its diff
  f-history get REV                the configuration a commit holds
  f-history remote URL [--branch B] | remote --clear
                                   where to push (SSH only)
  f-history record                 commit what changed and was confirmed
                                   (f-history.service)
  f-history push [--if-due]        push, with backoff (f-history-push.*)

What is in the repository, by its path there:

  system.yaml, fd.yaml, change-rules.yaml, features.yaml
                                   /etc/f's own, verbatim
  policy/...                       the policy fd runs: its file, or every
                                   .fw under its directory, at the same
                                   relative paths; and its tests/*.pkt

Not in it: the console's accounts and their password hashes, the
console's certificate and key, the setup code, the generated files, and
the contents of runtime tables (/etc/f/tables: bans and what agents and
`table add` write at run time, which are not reviewed changes). Those are
backed up by `save config` where they are configuration, and not at all
where they are secrets.

Who writes. This tool, as root: f-history.service, started by
f-history.path when the configuration or f-confd's confirm state changes,
and once when f-confd starts (the first run imports the configuration as
it is). A change is committed once no window is open, so what is kept is
what was confirmed; a change that was rolled back put the files back and
commits nothing. The author is who applied it: fd's window names its
user, f-confd's state names the user of every system commit, and
f-confd notes a system commit's comment in /var/lib/f/history/notes.jsonl.
A change nobody is known for (an edit by hand, an update's rollback) is
the box's own.

Where. The repository is /var/lib/f/config.git (bare), the rest is
/var/lib/f/history: both 0700 root. The remote and the branch are
/etc/f/history.yaml. The deploy key is made here (ed25519, no
passphrase) and only its public half is ever shown; the remote's host key
is pinned the first time it is used.
"""

import argparse
import datetime
import errno
import fcntl
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import syslog
import time

REPO = "/var/lib/f/config.git"
STATE = "/var/lib/f/history"
CONFIG = "/etc/f/history.yaml"
TOP_FILES = ("system.yaml", "fd.yaml", "change-rules.yaml", "features.yaml")
DEFAULT_POLICY = "/etc/f/rules.fw"
SETTLE_S = 3
WINDOW_POLL_S = 10
WINDOW_MOST_S = 25 * 3600
# Push backoff: one minute, doubling, at most an hour.
BACKOFF_FIRST_S = 60
BACKOFF_MOST_S = 3600
LOG_MOST = 500
SHOW_MOST_BYTES = 512 * 1024
TRAILER_RE = re.compile(
  r"(?m)^(Change-Id|Change-Kind|Confirm-Window|Box-Version): (.+)$")
REV_RE = re.compile(r"^[0-9a-f]{7,40}$")
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
SSH_URL_RES = (
  re.compile(r"^ssh://([A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+(:[0-9]{1,5})?"
             r"/[A-Za-z0-9._/~-]+$"),
  re.compile(r"^([A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+:[A-Za-z0-9._/~-]+$"),
)
BOX_AUTHOR = "the box"

class Refused(Exception):
  """A request that is not carried out, for the reason given."""

# -- Pure parts ----------------------------------------------------------

def check_url(url):
  """`url` when it is an SSH remote git understands. Raises Refused."""
  url = (url or "").strip()
  if url.startswith(("http://", "https://")):
    raise Refused("an HTTPS remote is not supported: use the SSH address "
                  "(git@host:path.git or ssh://git@host/path.git) and the "
                  "box's deploy key")
  if url.startswith("-") or not any(r.match(url) for r in SSH_URL_RES):
    raise Refused(f"'{url[:80]}' is not an SSH git address "
                  "(git@host:path.git or ssh://git@host:port/path.git)")
  return url

def check_branch(branch):
  """`branch` when it is a branch name. Raises Refused."""
  if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$", branch or "") or \
      ".." in branch or branch.endswith((".lock", "/", ".")) or \
      "//" in branch:
    raise Refused(f"'{str(branch)[:40]}' is not a branch name")
  return branch

def author_of(user, hostname):
  """(name, email) for a user: the user at this box, or the box."""
  if user and USER_RE.match(user) and user not in ("root", "f-confd",
                                                   "einheit-f"):
    return user, f"{user}@{hostname}"
  if user == "root":
    return "root", f"root@{hostname}"
  return BOX_AUTHOR, f"f@{hostname}"

def kinds_of(paths):
  """What a set of changed repository paths is: policy, system, other."""
  kinds = []
  if any(p.startswith("policy/") for p in paths):
    kinds.append("policy")
  if "system.yaml" in paths:
    kinds.append("system")
  if any(p in ("fd.yaml", "change-rules.yaml", "features.yaml")
         for p in paths):
    kinds.append("settings")
  return kinds or ["other"]

def message(subject_hint, paths, trailers, comment=""):
  """A commit message: the comment as its subject when there is one,
  else a generated one; the files; the trailers."""
  generated = subject_hint or "Change " + ", ".join(sorted(paths))[:60]
  subject = (comment.strip().splitlines() or [""])[0][:72] or generated
  body = []
  if comment.strip() and generated != subject:
    body.append(generated)
  body.append("Changed: " + ", ".join(sorted(paths)))
  lines = [subject, "", "\n".join(body), ""]
  lines += [f"{k}: {v}" for k, v in trailers if v]
  return "\n".join(lines).rstrip() + "\n"

def parse_config_text(text):
  """history.yaml: `remote:` and `branch:`."""
  out = {}
  for raw in text.splitlines():
    line = raw.split("#", 1)[0].strip()
    if ":" not in line:
      continue
    key, value = line.split(":", 1)
    out[key.strip()] = value.strip().strip("\"'")
  return out

def parse_confd_state(text):
  """f-confd's state file: (window open, [(commit id, author, time)])."""
  armed = False
  commits = []
  for line in text.splitlines():
    parts = line.split()
    if parts[:1] == ["PENDING"] and len(parts) >= 5:
      armed = parts[1] == "1"
    elif parts[:1] == ["COMMIT"] and len(parts) >= 5:
      commits.append((parts[1], "" if parts[3] == "-" else parts[3],
                      "" if parts[4] == "-" else parts[4]))
  return armed, commits

def iso_seconds(text):
  """An RFC 3339 time in seconds since the epoch, or 0."""
  try:
    return datetime.datetime.fromisoformat(
      text.replace("Z", "+00:00")).timestamp()
  except (ValueError, AttributeError):
    return 0

def backoff(attempts):
  """Seconds to wait after `attempts` failed pushes."""
  return min(BACKOFF_MOST_S, BACKOFF_FIRST_S * 2 ** max(0, attempts - 1))

# -- The box -------------------------------------------------------------

class System:
  """What runs commands and reads the clock. Tests replace it."""

  def run(self, argv, timeout=120, env=None, stdin=None):
    """Run `argv`; (exit status, stdout, stderr)."""
    try:
      r = subprocess.run(argv, capture_output=True, text=True,
                         timeout=timeout, check=False, input=stdin,
                         env={**os.environ, "LC_ALL": "C", **(env or {})})
    except FileNotFoundError:
      return 127, "", f"{argv[0]}: not found"
    except subprocess.TimeoutExpired:
      return 124, "", f"{argv[0]}: no answer in {timeout} s"
    return r.returncode, r.stdout, r.stderr

  def now(self):
    """Seconds since the epoch."""
    return time.time()

  def sleep(self, s):
    """Wait."""
    time.sleep(s)

  def hostname(self):
    """This box's name."""
    return socket.gethostname()

class History:
  """The repository, its records and its remote."""

  def __init__(self, root="/", system=None, out=None):
    self.root = root
    self.sys = system or System()
    self.out = out or sys.stderr
    self._lock = None

  def at(self, path):
    """`path` (absolute) under the root."""
    return os.path.join(self.root, path.lstrip("/"))

  @property
  def repo(self):
    """The bare repository."""
    return self.at(REPO)

  def state(self, name=""):
    """A file in the state directory."""
    return os.path.join(self.at(STATE), name)

  def log(self, line):
    """One line to the journal, as f-history whoever runs it (f-confd's
    stderr is f-confd's journal stream); to stderr off a box."""
    if os.environ.get("JOURNAL_STREAM") and self.out is sys.stderr:
      syslog.openlog("f-history", 0, syslog.LOG_DAEMON)
      syslog.syslog(syslog.LOG_INFO, line)
    else:
      print(f"f-history: {line}", file=self.out, flush=True)

  # ---- plumbing

  def git(self, *args, check=True, env=None, stdin=None, work=None):
    """Run git on the repository; its stdout."""
    argv = ["git", f"--git-dir={self.repo}"]
    if work:
      argv.append(f"--work-tree={work}")
    rc, out, err = self.sys.run(argv + list(args), env=env, stdin=stdin,
                                timeout=120)
    if check and rc != 0:
      raise Refused(f"git {args[0]}: {(err or out).strip()[:300]}")
    return out

  def lock(self):
    """Take the one lock a record or a push holds."""
    os.makedirs(self.state(), mode=0o700, exist_ok=True)
    fd = os.open(self.state(".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    while True:
      try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        break
      except OSError as e:
        if e.errno != errno.EINTR:
          os.close(fd)
          raise
    self._lock = fd

  def unlock(self):
    """Give the lock back."""
    if self._lock is not None:
      os.close(self._lock)
      self._lock = None

  def read_json(self, name, default):
    """A JSON file of the state directory, or `default`."""
    try:
      with open(self.state(name), encoding="utf-8") as f:
        j = json.load(f)
        return j if isinstance(j, type(default)) else default
    except (OSError, ValueError):
      return default

  def write_json(self, name, value):
    """A JSON file of the state directory, 0600, by a rename."""
    path = self.state(name)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
      json.dump(value, f, indent=1, sort_keys=True)
    os.replace(tmp, path)

  def config(self):
    """history.yaml: the remote and the branch."""
    try:
      with open(self.at(CONFIG), encoding="utf-8") as f:
        cfg = parse_config_text(f.read())
    except OSError:
      cfg = {}
    branch = cfg.get("branch") or re.sub(r"[^A-Za-z0-9._-]", "-",
                                         self.sys.hostname()) or "box"
    return {"remote": cfg.get("remote", ""), "branch": branch}

  def feature_on(self):
    """(on, why not): the `history` feature."""
    rc, text, _ = self.sys.run(["f-sysconf", "features", "--porcelain"],
                               timeout=20)
    if rc == 127:
      return True, ""
    for line in text.splitlines():
      parts = line.split()
      if len(parts) >= 2 and parts[0] == "history":
        if parts[1] == "on":
          return True, ""
        return False, ("the configuration's history is turned off on this "
                       "box (/etc/f/features.yaml)")
    return True, ""

  # ---- what the box runs

  def fd_status(self):
    """fd's status, or {}."""
    rc, text, _ = self.sys.run(["fctl", "status"], timeout=15)
    if rc != 0:
      return {}
    try:
      j = json.loads(text.strip().splitlines()[-1])
      return j if isinstance(j, dict) else {}
    except (ValueError, IndexError):
      return {}

  def confd(self):
    """(window open, commits) from f-confd's state file."""
    try:
      with open(self.at("/var/lib/f/confd/confd.state"),
                encoding="utf-8") as f:
        return parse_confd_state(f.read())
    except OSError:
      return False, []

  def snapshot(self, fd=None):
    """{repository path: bytes} of the configuration as it is now."""
    fd = self.fd_status() if fd is None else fd
    files = {}
    for name in TOP_FILES:
      src = self.at("/etc/f/" + name)
      if name == "fd.yaml" and fd.get("log_level_persisted_to"):
        src = self.at(fd["log_level_persisted_to"])
      if os.path.isfile(src):
        with open(src, "rb") as f:
          files[name] = f.read()
    policy = self.at(fd.get("autoreload_source") or DEFAULT_POLICY)
    policy = policy.rstrip("/")
    if os.path.isdir(policy):
      # main.fw and the files it imports, at their paths under policy/.
      for dirpath, dirnames, filenames in os.walk(policy):
        dirnames.sort()
        for name in sorted(filenames):
          if name.endswith(".fw"):
            self._take(files, policy, os.path.join(dirpath, name), "")
    elif os.path.isfile(policy):
      self._take(files, os.path.dirname(policy), policy, "")
    # The tests are beside the policy, file or directory: /etc/f/tests.
    tests = os.path.join(os.path.dirname(policy), "tests")
    for dirpath, dirnames, filenames in os.walk(tests):
      dirnames.sort()
      for name in sorted(filenames):
        if name.endswith(".pkt"):
          self._take(files, tests, os.path.join(dirpath, name), "tests/")
    return files

  @staticmethod
  def _take(files, base, full, prefix):
    """One policy file, at policy/<prefix><its path under `base`>."""
    with open(full, "rb") as f:
      rel = os.path.relpath(full, base).replace(os.sep, "/")
      files["policy/" + prefix + rel] = f.read()

  def window(self, fd=None):
    """What waits to be confirmed: {"policy": {...}, "system": bool}."""
    fd = self.fd_status() if fd is None else fd
    armed, _ = self.confd()
    out = {"system": armed, "policy": None}
    if fd.get("policy_unconfirmed"):
      out["policy"] = {k: fd.get(f"policy_pending_{k}", "")
                       for k in ("by", "from", "summary", "id", "comment")}
      out["policy"]["window_s"] = fd.get("policy_window_s", 0)
    return out

  def version(self, fd):
    """The version of f the box runs."""
    return fd.get("fd_version", "")

  # ---- the repository

  def ensure_repo(self):
    """The bare repository, and the state directory, root's alone."""
    os.makedirs(self.state(), mode=0o700, exist_ok=True)
    os.chmod(self.state(), 0o700)
    if not os.path.isdir(os.path.join(self.repo, "objects")):
      os.makedirs(self.repo, mode=0o700, exist_ok=True)
      rc, _, err = self.sys.run(["git", "init", "-q", "--bare",
                                 "--initial-branch=main", self.repo])
      if rc == 127:
        raise Refused("git is not installed on this box (apt install git): "
                      "the configuration's history is not recorded")
      if rc != 0:
        raise Refused(f"git init: {err.strip()[:200]}")
    os.chmod(self.repo, 0o700)

  def head(self):
    """The newest commit, or ''."""
    rc, out, _ = self.sys.run(["git", f"--git-dir={self.repo}", "rev-parse",
                               "--verify", "-q", "HEAD"])
    return out.strip() if rc == 0 else ""

  def tree(self, files):
    """The tree object of `files` (path: bytes)."""
    work = self.state("work")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, mode=0o700)
    for rel, data in files.items():
      path = os.path.join(work, rel)
      os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
      with open(path, "wb") as f:
        f.write(data)
    env = {"GIT_INDEX_FILE": self.state("index")}
    try:
      os.unlink(self.state("index"))
    except FileNotFoundError:
      pass
    self.git("add", "-A", ".", env=env, work=work)
    tree = self.git("write-tree", env=env).strip()
    shutil.rmtree(work, ignore_errors=True)
    return tree

  def changed_paths(self, tree):
    """Repository paths whose content differs between HEAD and `tree`."""
    head = self.head()
    if not head:
      return sorted(self.git("ls-tree", "-r", "--name-only",
                             tree).split())
    return sorted(self.git("diff-tree", "-r", "--name-only", "--no-renames",
                           head, tree).split())

  def commit(self, tree, msg, author, at_s):
    """A commit of `tree` on HEAD; its id."""
    head = self.head()
    name, email = author
    stamp = f"{int(at_s)} +0000"
    env = {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email,
           "GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_NAME": "f-history",
           "GIT_COMMITTER_EMAIL": f"f-history@{self.sys.hostname()}",
           "GIT_COMMITTER_DATE": stamp}
    argv = ["commit-tree", tree, "-F", "-"]
    if head:
      argv[2:2] = ["-p", head]
    sha = self.git(*argv, env=env, stdin=msg).strip()
    self.git("update-ref", "refs/heads/main", sha)
    return sha

  # ---- who made a change

  def notes(self, since_s):
    """f-confd's notes of system commits since `since_s`, oldest first."""
    out = []
    try:
      with open(self.state("notes.jsonl"), encoding="utf-8") as f:
        for line in f:
          try:
            j = json.loads(line)
          except ValueError:
            continue
          if isinstance(j, dict) and j.get("at_s", 0) >= since_s:
            out.append(j)
    except OSError:
      pass
    return out

  def system_author(self, since_s):
    """(user, comment, commit id) of the newest system commit since
    `since_s`, from f-confd's state and its notes."""
    _, commits = self.confd()
    newest = None
    for ident, author, stamp in commits:
      t = iso_seconds(stamp)
      if t + 1 >= since_s and (newest is None or t >= newest[2]):
        newest = (ident, author, t)
    notes = self.notes(since_s - 5)
    note = notes[-1] if notes else {}
    if newest is None:
      return note.get("who", ""), note.get("comment", ""), ""
    comment = note.get("comment", "") if note.get("who") in (
      newest[1], "") else ""
    return newest[1], comment, newest[0]

  # ---- verbs

  def record(self):
    """Commit what changed, once no window is open."""
    on, why = self.feature_on()
    if not on:
      return {"ok": True, "skipped": why}
    self.lock()
    try:
      self.ensure_repo()
      st = self.read_json("state.json", {})
      if not self.head():
        fd = self.fd_status()
        files = self.snapshot(fd)
        host = self.sys.hostname()
        msg = message("Import the configuration as it is", list(files),
                      [("Change-Kind", "import"),
                       ("Box-Version", self.version(fd))])
        sha = self.commit(self.tree(files), msg, author_of("", host),
                          self.sys.now())
        st["recorded_s"] = int(self.sys.now())
        self.write_json("state.json", st)
        self.log(f"imported the configuration as {sha[:12]}")
        imported = True
      else:
        imported = False
    finally:
      self.unlock()
    if imported:
      pushed = self.push() if self.config()["remote"] else {}
      return {"ok": True, "commit": sha, "import": True, "push": pushed}
    self.lock()
    try:
      self.sys.sleep(SETTLE_S)
      # Wait for every window to close, keeping what it said.
      seen_policy, seen_system, waited = None, False, 0
      while True:
        fd = self.fd_status()
        w = self.window(fd)
        if w["policy"]:
          seen_policy = w["policy"]
        seen_system = seen_system or w["system"]
        if not w["policy"] and not w["system"]:
          break
        if waited >= WINDOW_MOST_S:
          return {"ok": True, "skipped": "a window stayed open too long"}
        self.unlock()
        self.sys.sleep(WINDOW_POLL_S)
        waited += WINDOW_POLL_S
        self.lock()
      tree = self.tree(self.snapshot(fd))
      paths = self.changed_paths(tree)
      if not paths:
        return {"ok": True, "skipped": "nothing that is kept changed (an "
                "unconfirmed change was rolled back, or none was made)"}
      kinds = kinds_of(paths)
      since = st.get("recorded_s", 0)
      host = self.sys.hostname()
      user, comment, change_id, summary, window = "", "", "", "", "none"
      last = fd.get("policy_last_change") or {}
      if "policy" in kinds:
        if seen_policy and last.get("state") == "confirmed" and \
            last.get("id", "") == seen_policy.get("id", ""):
          user = seen_policy.get("by", "")
          comment = seen_policy.get("comment", "")
          summary = seen_policy.get("summary", "")
          change_id = seen_policy.get("id", "")
          window = f"confirmed ({seen_policy.get('window_s', 0) // 60} min)"
        elif last.get("state") == "confirmed" and \
            last.get("id", "") != st.get("policy_change", ""):
          # The window closed before this looked: fd's record of how
          # the last one ended, once.
          user, summary = last.get("who", ""), last.get("summary", "")
          comment = last.get("comment", "")
          change_id, window = last.get("id", ""), "confirmed"
      if "system" in kinds and not user:
        user, comment, change_id = self.system_author(since)
        window = "confirmed" if seen_system else "none"
      what = {"policy": "the policy", "system": "the system configuration",
              "settings": "the box's settings", "other": "the configuration"}
      hint = summary or "Change " + " and ".join(what[k] for k in kinds)
      msg = message(hint, paths, [
        ("Change-Id", change_id), ("Change-Kind", ", ".join(kinds)),
        ("Confirm-Window", window), ("Box-Version", self.version(fd))],
        comment)
      sha = self.commit(tree, msg, author_of(user, host), self.sys.now())
      st["recorded_s"] = int(self.sys.now())
      if last.get("id"):
        st["policy_change"] = last.get("id", "")
      self.write_json("state.json", st)
      self.log(f"{sha[:12]} by {author_of(user, host)[0]}: "
               f"{msg.splitlines()[0]}")
    finally:
      self.unlock()
    pushed = self.push() if self.config()["remote"] else {}
    return {"ok": True, "commit": sha, "push": pushed}

  def ssh_env(self):
    """How git reaches the remote: the box's key, the pinned host key."""
    key = self.state("id_ed25519")
    known = self.state("known_hosts")
    return {"GIT_SSH_COMMAND":
            f"ssh -i {key} -o IdentitiesOnly=yes -o IdentityAgent=none "
            "-o BatchMode=yes "
            f"-o UserKnownHostsFile={known} "
            "-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 "
            "-o GlobalKnownHostsFile=/dev/null",
            "GIT_TERMINAL_PROMPT": "0"}

  def ensure_key(self):
    """The deploy key, made once; its public half."""
    os.makedirs(self.state(), mode=0o700, exist_ok=True)
    key = self.state("id_ed25519")
    if not os.path.exists(key):
      rc, _, err = self.sys.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
         f"f-history@{self.sys.hostname()}", "-f", key])
      if rc != 0:
        raise Refused(f"no deploy key could be made: {err.strip()[:200]}")
    os.chmod(key, 0o600)
    with open(key + ".pub", encoding="utf-8") as f:
      return f.read().strip()

  def host_keys(self):
    """The pinned host key(s): fingerprints, or []."""
    known = self.state("known_hosts")
    if not os.path.exists(known):
      return []
    rc, out, _ = self.sys.run(["ssh-keygen", "-l", "-f", known])
    return [line.strip() for line in out.splitlines() if line.strip()] \
      if rc == 0 else []

  def push(self, if_due=False):
    """Push HEAD to the remote's branch; backoff on failure."""
    cfg = self.config()
    if not cfg["remote"]:
      return {"ok": True, "skipped": "no remote"}
    self.lock()
    try:
      st = self.read_json("push.json", {})
      head = self.head()
      now = self.sys.now()
      if not head:
        return {"ok": True, "skipped": "nothing recorded yet"}
      if if_due and (st.get("pushed") == head or
                     now < st.get("next_s", 0)):
        return {"ok": True, "skipped": "nothing due"}
      self.ensure_key()
      rc, out, err = self.sys.run(
        ["git", f"--git-dir={self.repo}", "push", "--porcelain",
         cfg["remote"], f"{head}:refs/heads/{cfg['branch']}"],
        env=self.ssh_env(), timeout=90)
      st["at_s"] = int(now)
      if rc == 0:
        st.update({"ok": True, "error": "", "attempts": 0, "next_s": 0,
                   "pushed": head, "pushed_s": int(now)})
        self.log(f"pushed {head[:12]} to {cfg['branch']}")
      else:
        attempts = st.get("attempts", 0) + 1
        why = (err or out).strip().splitlines()
        why = [line for line in why if line and not line.startswith("To ")]
        st.update({"ok": False, "attempts": attempts,
                   "error": " ".join(why)[-300:] or f"exit {rc}",
                   "next_s": int(now + backoff(attempts))})
        self.log(f"push failed ({attempts}): {st['error']}")
      self.write_json("push.json", st)
      return {"ok": rc == 0, **({"error": st["error"]} if rc else {}),
              "pushed": st.get("pushed", "")}
    finally:
      self.unlock()

  def set_remote(self, url="", branch="", clear=False):
    """Where to push; makes the deploy key. Clearing forgets the pinned
    host key too."""
    if clear:
      path = self.at(CONFIG)
      if os.path.exists(path):
        os.unlink(path)
      for name in ("known_hosts", "push.json"):
        try:
          os.unlink(self.state(name))
        except FileNotFoundError:
          pass
      self.sys.run(["systemctl", "disable", "--now",
                    "f-history-push.timer"], timeout=60)
      return {"ok": True, "message": "no remote"}
    url = check_url(url)
    branch = check_branch(branch or self.config()["branch"])
    old = self.config()["remote"]
    path = self.at(CONFIG)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
      f.write("# Where f-history pushes the configuration's history.\n"
              f"remote: \"{url}\"\nbranch: \"{branch}\"\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    if old != url:
      # Another host: its key is pinned anew on first use.
      for name in ("known_hosts", "push.json"):
        try:
          os.unlink(self.state(name))
        except FileNotFoundError:
          pass
    pub = self.ensure_key()
    self.sys.run(["systemctl", "enable", "--now", "f-history-push.timer"],
                 timeout=60)
    return {"ok": True, "remote": url, "branch": branch, "public_key": pub,
            "message": f"pushes to {url}, branch {branch}"}

  def request_push(self):
    """Push now, from a unit (f-confd has no network)."""
    if not self.config()["remote"]:
      raise Refused("no remote is set: `set history remote <url>`")
    st = self.read_json("push.json", {})
    st["next_s"] = 0
    self.write_json("push.json", st)
    rc, _, err = self.sys.run(["systemctl", "start", "--no-block",
                               "f-history-push.service"], timeout=30)
    if rc != 0:
      raise Refused(f"f-history-push.service did not start: "
                    f"{err.strip()[:200]}")
    return {"ok": True, "message": "push started"}

  def status(self):
    """What the console and `show history` show."""
    on, why = self.feature_on()
    cfg = self.config()
    head = self.head() if os.path.isdir(self.repo) else ""
    count = 0
    if head:
      count = int(self.git("rev-list", "--count", head).strip() or 0)
    pub = ""
    if os.path.exists(self.state("id_ed25519.pub")):
      with open(self.state("id_ed25519.pub"), encoding="utf-8") as f:
        pub = f.read().strip()
    push = self.read_json("push.json", {})
    return {"ok": True, "feature": on, "feature_off": why,
            "repository": REPO, "head": head, "commits": count,
            "remote": cfg["remote"], "branch": cfg["branch"],
            "public_key": pub, "host_keys": self.host_keys(),
            "push": push, "behind": bool(cfg["remote"] and head and
                                         push.get("pushed") != head)}

  def log_entries(self, limit=50):
    """The newest commits."""
    if not self.head():
      return {"ok": True, "commits": []}
    limit = max(1, min(int(limit), LOG_MOST))
    out = self.git("log", f"-n{limit}", "--name-only",
                   "--format=%x1e%H%x1f%an%x1f%ae%x1f%at%x1f%s%x1f%B%x1f")
    commits = []
    for rec in out.split("\x1e")[1:]:
      parts = rec.split("\x1f")
      if len(parts) < 7:
        continue
      sha, name, email, at, subject, body, files = parts[:7]
      trailers = dict(TRAILER_RE.findall(body))
      commits.append({"sha": sha, "short": sha[:10], "author": name,
                      "email": email, "at_s": int(at), "subject": subject,
                      "trailers": trailers,
                      "files": [f for f in files.split("\n") if f]})
    return {"ok": True, "commits": commits}

  def resolve(self, rev):
    """A full commit id for `rev`. Raises Refused."""
    if not REV_RE.match(rev or ""):
      raise Refused(f"'{str(rev)[:40]}' is not a commit")
    rc, out, _ = self.sys.run(["git", f"--git-dir={self.repo}", "rev-parse",
                               "--verify", "-q", f"{rev}^{{commit}}"])
    if rc != 0:
      raise Refused(f"there is no commit {rev}")
    return out.strip()

  def show(self, rev):
    """One commit, with its diff against its parent."""
    sha = self.resolve(rev)
    entry = self.log_entries_of(sha)
    diff = self.git("show", "--format=", "--no-color", "--patch",
                    "--find-renames", sha)
    cut = len(diff.encode("utf-8")) > SHOW_MOST_BYTES
    if cut:
      diff = diff.encode("utf-8")[:SHOW_MOST_BYTES].decode("utf-8",
                                                           "ignore")
    parent = self.sys.run(["git", f"--git-dir={self.repo}", "rev-parse",
                           "--verify", "-q", f"{sha}^"])[1].strip()
    changes = []
    status = self.git("diff-tree", "-r", "--no-renames", "--name-status",
                      "--root", sha)
    for line in status.splitlines():
      if "\t" not in line:
        continue
      kind, path = line.split("\t", 1)

      def at(rev, path=path):
        if not rev:
          return ""
        rc, out, _ = self.sys.run(["git", f"--git-dir={self.repo}", "show",
                                   f"{rev}:{path}"])
        return out[:SHOW_MOST_BYTES // 2] if rc == 0 else ""
      changes.append({"path": path, "status": kind[:1],
                      "before": at(parent), "after": at(sha)})
    return {"ok": True, **entry, "diff": diff, "cut": cut,
            "parent": parent, "changes": changes}

  def log_entries_of(self, sha):
    """One commit's entry, as `log` has it."""
    out = self.git("log", "-n1", "--name-only",
                   "--format=%x1e%H%x1f%an%x1f%ae%x1f%at%x1f%s%x1f%B%x1f",
                   sha)
    parts = out.split("\x1e")[1].split("\x1f")
    trailers = dict(TRAILER_RE.findall(parts[5]))
    return {"sha": parts[0], "short": parts[0][:10], "author": parts[1],
            "email": parts[2], "at_s": int(parts[3]), "subject": parts[4],
            "body": parts[5], "trailers": trailers,
            "files": [f for f in parts[6].split("\n") if f]}

  def get(self, rev):
    """The configuration a commit holds, for a restore."""
    sha = self.resolve(rev)
    paths = self.git("ls-tree", "-r", "--name-only", sha).split()

    def text(path):
      return self.git("show", f"{sha}:{path}") if path in paths else ""
    policy = [p for p in paths if p.startswith("policy/") and
              p.endswith(".fw") and not p.startswith("policy/tests/")]
    # A policy directory is main.fw and the files it imports: they go
    # back by name (the reader assembles them as the compiler does); a
    # one-file policy is its text.
    is_dir = "policy/main.fw" in policy
    single = "" if is_dir else (policy[0] if len(policy) == 1 else "")
    self.log(f"{sha[:12]} read for a restore")
    return {"ok": True, "sha": sha, "system_yaml": text("system.yaml"),
            "rules_fw": text(single) if single else "",
            "fd_yaml": text("fd.yaml"),
            "policy_files": [{"name": p[len("policy/"):], "text": text(p)}
                             for p in policy] if is_dir else [],
            "at_s": self.log_entries_of(sha)["at_s"]}

def main(argv=None):
  """Parse the command line and do what it names."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--json", action="store_true", help="answer in JSON")
  ap.add_argument("--root", default="/", help=argparse.SUPPRESS)
  ap.add_argument("--by", default="", help="who asked")
  sub = ap.add_subparsers(dest="what", required=True)
  sub.add_parser("status")
  lg = sub.add_parser("log")
  lg.add_argument("--limit", type=int, default=50)
  sh = sub.add_parser("show")
  sh.add_argument("rev")
  gt = sub.add_parser("get")
  gt.add_argument("rev")
  rm = sub.add_parser("remote")
  rm.add_argument("url", nargs="?", default="")
  rm.add_argument("--branch", default="")
  rm.add_argument("--clear", action="store_true")
  sub.add_parser("record")
  ps = sub.add_parser("push")
  ps.add_argument("--if-due", action="store_true")
  sub.add_parser("request-push")
  args = ap.parse_args(argv)
  os.umask(0o077)
  h = History(args.root)
  try:
    if args.what == "status":
      result = h.status()
    elif args.what == "log":
      result = h.log_entries(args.limit)
    elif args.what == "show":
      result = h.show(args.rev)
    elif args.what == "get":
      result = h.get(args.rev)
    elif args.what == "remote":
      result = h.set_remote(args.url, args.branch, args.clear)
      h.log(f"remote {'cleared' if args.clear else args.url}"
            f"{' by ' + args.by if args.by else ''}")
    elif args.what == "record":
      result = h.record()
    elif args.what == "push":
      result = h.push(args.if_due)
    else:
      result = h.request_push()
  except Refused as e:
    result = {"ok": False, "error": str(e)}
  print(json.dumps(result, sort_keys=True) if args.json
        else json.dumps(result, indent=1, sort_keys=True))
  return 0 if result.get("ok", True) else 1

if __name__ == "__main__":
  sys.exit(main())
