#!/usr/bin/env python3
"""f-backup: the box backs its configuration up by itself, on a
schedule or after every change, and keeps the backups on its own disk.

A backup is the document `einheit-f save config` writes and the
console's Settings, Backup downloads: system.yaml, the policy and
fd.yaml, verbatim, with a digest over the three. `f-sysconf
save-config` renders it, so there is one implementation of the format.
It holds no console password hashes and no private key.

  f-backup status                  schedule, retention, stored backups
  f-backup take [--trigger T]      take one now (T: manual by default)
  f-backup get ID                  one backup's document, as JSON
  f-backup delete ID               remove one
  f-backup schedule MODE [--at HH:MM] [--day DAY]
                                   off, daily, weekly or change
  f-backup keep [--last N] [--days N]
                                   how many to keep, and how long
  f-backup run TRIGGER             what a unit runs: schedule or change
  f-backup reschedule              write the timer for the schedule
                                   (f-backup-schedule.service)

Who runs what. f-confd is the door for the console and the CLI: it runs
`status`, `take`, `get`, `delete`, `schedule` and `keep` with the
caller's name. f-confd may write /etc/f and /var/lib/f but not
/etc/systemd, so `schedule` writes /etc/f/backup.yaml and starts
f-backup-schedule.service, which writes the timer's drop-in as root.
f-backup.timer runs f-backup@schedule.service; f-backup-change.path
runs f-backup@change.service when the live configuration or f-confd's
confirm state changes.

Where: /var/lib/f/backups, mode 0700, every file 0600, owned by root.
Each backup is <id>.f-backup with its facts beside it in <id>.json.
"""

import argparse
import datetime
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import syslog
import time

MODES = ("off", "daily", "weekly", "change")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
TRIGGERS = ("manual", "schedule", "change")
DEFAULT_CONFIG = {"schedule": "off", "at": "03:00", "day": "sun",
                  "keep_last": 14, "keep_days": 0}
# The most either retention number may be: a limit nobody would type
# on purpose, and one that keeps a runaway schedule off the disk.
MOST_KEEP = 1000
MOST_DAYS = 3650
# How long a change trigger waits for the files of one change to be
# written (system.yaml and the generated files, or a policy and its
# tests) before it reads them.
SETTLE_S = 5
ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{4}$")
AT_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
# While a change waits to be confirmed, how often a change backup looks
# again, and for how long at most (the longest window is a day).
WINDOW_POLL_S = 15
WINDOW_MOST_S = 25 * 3600
SUFFIX = ".f-backup"
TIMER = "f-backup.timer"
CHANGE_PATH = "f-backup-change.path"
DROPIN = "f-backup.timer.d/schedule.conf"

class Refused(Exception):
  """A request that is not carried out, for the reason given."""

# -- Pure parts --------------------------------------------------------

def check_config(cfg):
  """`cfg` with its values checked and normalised. Raises Refused."""
  out = dict(DEFAULT_CONFIG)
  unknown = sorted(set(cfg) - set(DEFAULT_CONFIG))
  if unknown:
    raise Refused(f"unknown key(s) {', '.join(unknown)}; backup.yaml may "
                  f"set {', '.join(sorted(DEFAULT_CONFIG))}")
  out.update({k: v for k, v in cfg.items() if v is not None})
  out["schedule"] = str(out["schedule"]).lower()
  if out["schedule"] not in MODES:
    raise Refused(f"a schedule is one of {', '.join(MODES)}")
  out["at"] = str(out["at"])
  if not AT_RE.match(out["at"]):
    raise Refused(f"'{out['at'][:16]}' is not a time of day (HH:MM, "
                  "00:00 to 23:59)")
  out["day"] = str(out["day"]).lower()[:3]
  if out["day"] not in DAYS:
    raise Refused(f"a day is one of {', '.join(DAYS)}")
  for key, most in (("keep_last", MOST_KEEP), ("keep_days", MOST_DAYS)):
    v = out[key]
    if isinstance(v, bool) or not isinstance(v, int):
      try:
        v = int(str(v))
      except ValueError as e:
        raise Refused(f"{key} is a whole number") from e
    if not 0 <= v <= most:
      raise Refused(f"{key} is 0 to {most} (0: no limit)")
    out[key] = v
  if out["keep_last"] == 0 and out["keep_days"] == 0:
    raise Refused("keep at least the last N or the last N days: with "
                  "neither, backups would fill the disk")
  return out

def on_calendar(cfg):
  """The OnCalendar= of a schedule, or '' when no timer runs."""
  if cfg["schedule"] == "daily":
    return f"*-*-* {cfg['at']}:00"
  if cfg["schedule"] == "weekly":
    return f"{cfg['day'].capitalize()} *-*-* {cfg['at']}:00"
  return ""

def render_dropin(cfg):
  """The timer's drop-in for `cfg`."""
  return ("# Written by f-backup from /etc/f/backup.yaml; changed by\n"
          "# `einheit-f set backup schedule` and Settings, Backup.\n"
          "[Timer]\nOnCalendar=\n"
          f"OnCalendar={on_calendar(cfg)}\n")

def render_config(cfg):
  """backup.yaml's text."""
  return ("# Scheduled backups of this box's configuration (f-backup).\n"
          "# schedule: off, daily, weekly or change (after every applied\n"
          "# change); at: HH:MM in the box's time; day: for weekly.\n"
          "# keep_last / keep_days: 0 is no limit, never both.\n"
          f"schedule: {cfg['schedule']}\n"
          f"at: \"{cfg['at']}\"\n"
          f"day: {cfg['day']}\n"
          f"keep_last: {cfg['keep_last']}\n"
          f"keep_days: {cfg['keep_days']}\n")

def parse_config_text(text):
  """backup.yaml's mapping, read without a YAML library: the file has
  five scalar keys and this tool wrote it."""
  out = {}
  for raw in text.splitlines():
    line = raw.split("#", 1)[0].strip()
    if not line:
      continue
    if ":" not in line:
      raise Refused(f"backup.yaml: '{line[:40]}' is not `key: value`")
    key, value = line.split(":", 1)
    value = value.strip().strip("\"'")
    out[key.strip()] = int(value) if value.isdigit() and \
      key.strip().startswith("keep") else value
  return out

def expired(backups, keep_last, keep_days, now):
  """The ids of `backups` that retention removes, oldest first.

  A backup goes when it is not among the newest `keep_last` (when that
  is set) or older than `keep_days` days (when that is set). The newest
  backup is never removed: a box that was off for a month still has
  the configuration it had."""
  newest_first = sorted(backups, key=lambda b: (b["at_s"], b["id"]),
                        reverse=True)
  out = []
  for i, b in enumerate(newest_first):
    if i == 0:
      continue
    if keep_last and i >= keep_last:
      out.append(b["id"])
    elif keep_days and now - b["at_s"] > keep_days * 86400:
      out.append(b["id"])
  return list(reversed(out))

def document_facts(text):
  """The header of a backup document: digest, version, hostname and
  when it was taken."""
  facts = {}
  for line in text.splitlines()[:40]:
    m = re.match(r"^(digest|source_version|source_hostname|taken_at|"
                 r"format):\s*(.*)$", line)
    if m:
      facts[m.group(1)] = m.group(2).strip()
  return facts

def new_id(now, token=None):
  """A backup's id: when, to the second, in UTC, and four hex digits."""
  stamp = datetime.datetime.fromtimestamp(
    now, datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
  return f"{stamp}-{token or secrets.token_hex(2)}"

def parse_confd_pending(text):
  """f-confd's state file: True while a network change waits to be
  confirmed."""
  for line in text.splitlines():
    parts = line.split()
    if parts and parts[0] == "PENDING" and len(parts) >= 5:
      return parts[1] == "1"
  return False

def write_private(path, data):
  """Write `data` (bytes or text) to `path`, mode 0600, by a rename."""
  if isinstance(data, str):
    data = data.encode("utf-8")
  tmp = f"{path}.{os.getpid()}.tmp"
  fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
  try:
    os.write(fd, data)
    os.fsync(fd)
  finally:
    os.close(fd)
  os.chmod(tmp, 0o600)
  os.replace(tmp, path)

# -- The box -----------------------------------------------------------

class Paths:
  """Every file this touches, under `root` (/ on a box)."""

  def __init__(self, root="/"):
    self.root = root

  def at(self, path):
    """`path` (absolute) under the root."""
    return os.path.join(self.root, path.lstrip("/"))

  @property
  def config(self):
    """The schedule and the retention."""
    return self.at("/etc/f/backup.yaml")

  @property
  def store(self):
    """Where the backups are."""
    return self.at("/var/lib/f/backups")

  @property
  def unit_dir(self):
    """Where the timer's drop-in is written."""
    return self.at("/etc/systemd/system")

  @property
  def confd_state(self):
    """f-confd's durable state, which says whether a window is open."""
    return self.at("/var/lib/f/confd/confd.state")

class System:
  """What runs commands and reads the clock. Tests replace it."""

  def run(self, argv, timeout=120):
    """Run `argv`; (exit status, stdout, stderr)."""
    try:
      r = subprocess.run(argv, capture_output=True, text=True,
                         timeout=timeout, check=False,
                         env={**os.environ, "LC_ALL": "C"})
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

class Backups:
  """The store, the schedule and the retention."""

  def __init__(self, paths=None, system=None, out=None):
    self.paths = paths or Paths()
    self.sys = system or System()
    # The journal; never stdout, which is the answer f-confd reads.
    self.out = out or sys.stderr
    self._lock = None

  def log(self, line):
    """One line to the journal, as f-backup whoever runs it (f-confd's
    stderr is f-confd's journal stream); to stderr off a box."""
    if os.environ.get("JOURNAL_STREAM") and self.out is sys.stderr:
      syslog.openlog("f-backup", 0, syslog.LOG_DAEMON)
      syslog.syslog(syslog.LOG_INFO, line)
    else:
      print(f"f-backup: {line}", file=self.out, flush=True)

  # ---- the lock and the store

  def ensure_store(self):
    """The store directory, root's alone."""
    os.makedirs(self.paths.store, mode=0o700, exist_ok=True)
    os.chmod(self.paths.store, 0o700)

  def lock(self):
    """Take the store's lock (blocking)."""
    self.ensure_store()
    fd = os.open(os.path.join(self.paths.store, ".lock"),
                 os.O_RDWR | os.O_CREAT, 0o600)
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

  def path_of(self, ident, ext=SUFFIX):
    """A backup's file, refusing anything that is not an id."""
    if not ID_RE.match(ident or ""):
      raise Refused(f"'{str(ident)[:40]}' is not a backup id")
    return os.path.join(self.paths.store, ident + ext)

  def list(self):
    """Every stored backup's facts, newest first."""
    out = []
    try:
      names = os.listdir(self.paths.store)
    except OSError:
      return out
    for name in names:
      if not name.endswith(".json") or not ID_RE.match(name[:-5]):
        continue
      try:
        with open(os.path.join(self.paths.store, name),
                  encoding="utf-8") as f:
          meta = json.load(f)
      except (OSError, ValueError):
        continue
      if not os.path.exists(self.path_of(name[:-5])):
        continue
      out.append(meta)
    out.sort(key=lambda b: (b.get("at_s", 0), b.get("id", "")),
             reverse=True)
    return out

  # ---- configuration

  def config(self):
    """backup.yaml with its defaults; a broken file is refused."""
    try:
      with open(self.paths.config, encoding="utf-8") as f:
        text = f.read()
    except FileNotFoundError:
      return dict(DEFAULT_CONFIG)
    except OSError as e:
      raise Refused(f"{self.paths.config} cannot be read: {e}") from e
    return check_config(parse_config_text(text))

  def write_config(self, cfg):
    """backup.yaml, by a rename. 0644: it says when, not what."""
    path = self.paths.config
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
      f.write(render_config(cfg))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)

  def feature_on(self):
    """(on, why not): the `backups` feature on this box."""
    rc, text, _ = self.sys.run(["f-sysconf", "features", "--porcelain"],
                               timeout=20)
    if rc == 127:
      return True, ""
    for line in text.splitlines():
      parts = line.split()
      if len(parts) >= 2 and parts[0] == "backups":
        if parts[1] == "on":
          return True, ""
        return False, ("scheduled backups are turned off on this box "
                       "(/etc/f/features.yaml)")
    return True, ""

  # ---- facts about the box

  def fd_status(self):
    """fd's status as JSON, or {} when it does not answer."""
    rc, text, _ = self.sys.run(["fctl", "status"], timeout=15)
    if rc != 0:
      return {}
    try:
      j = json.loads(text.strip().splitlines()[-1])
      return j if isinstance(j, dict) else {}
    except (ValueError, IndexError):
      return {}

  def window_open(self):
    """True while a change waits to be confirmed: a network change in
    f-confd, or a policy change in fd."""
    try:
      with open(self.paths.confd_state, encoding="utf-8") as f:
        if parse_confd_pending(f.read()):
          return True
    except OSError:
      pass
    return bool(self.fd_status().get("policy_unconfirmed"))

  def next_run(self):
    """When the timer fires next, in seconds since the epoch, or 0."""
    rc, text, _ = self.sys.run(
      ["systemctl", "show", "-p", "NextElapseUSecRealtime", "--value",
       "--timestamp=unix", TIMER], timeout=20)
    text = text.strip()
    if rc == 0 and text.startswith("@") and text[1:].isdigit():
      return int(text[1:])
    return 0

  def document(self):
    """The `save config` document of the box as it runs now."""
    fd = self.fd_status()
    argv = ["f-sysconf", "save-config"]
    policy = fd.get("autoreload_source") or ""
    if policy and os.path.isfile(policy):
      argv += ["--policy", policy]
    daemon = fd.get("log_level_persisted_to") or ""
    if daemon:
      argv += ["--fd-config", daemon]
    rc, text, err = self.sys.run(argv, timeout=60)
    if rc != 0 or not text.strip():
      raise Refused("the configuration could not be read: "
                    f"{(err or text).strip()[:300] or f'exit {rc}'}")
    return text

  # ---- verbs

  def status(self):
    """What the console and `show backups` show."""
    on, why_off = self.feature_on()
    try:
      cfg = self.config()
      config_error = ""
    except Refused as e:
      cfg, config_error = dict(DEFAULT_CONFIG), str(e)
    backups = self.list()
    return {"ok": True, "feature": on, "feature_off": why_off,
            "config": cfg, "config_error": config_error,
            "on_calendar": on_calendar(cfg),
            "next_s": self.next_run() if on_calendar(cfg) else 0,
            "store": "/var/lib/f/backups",
            "total_bytes": sum(b.get("size", 0) for b in backups),
            "backups": backups}

  def take(self, trigger="manual", by="", if_changed=False):
    """Take a backup now and apply the retention. The new backup's
    facts, or {"skipped": why} when `if_changed` found nothing new."""
    if trigger not in TRIGGERS:
      raise Refused(f"a trigger is one of {', '.join(TRIGGERS)}")
    on, why_off = self.feature_on()
    if not on and trigger != "manual":
      raise Refused(why_off)
    text = self.document()
    facts = document_facts(text)
    self.lock()
    try:
      existing = self.list()
      if if_changed and existing and \
          existing[0].get("digest") == facts.get("digest"):
        return {"ok": True, "skipped": "the configuration is the one the "
                "newest backup holds", "id": existing[0]["id"]}
      now = self.sys.now()
      ident = new_id(now)
      data = text.encode("utf-8")
      write_private(self.path_of(ident), data)
      meta = {"id": ident, "at_s": int(now), "trigger": trigger,
              "by": by, "size": len(data),
              "digest": facts.get("digest", ""),
              "sha256": hashlib.sha256(data).hexdigest(),
              "version": facts.get("source_version", ""),
              "hostname": facts.get("source_hostname", ""),
              "encrypted": False}
      write_private(self.path_of(ident, ".json"),
                    json.dumps(meta, sort_keys=True) + "\n")
      removed = self.prune(existing + [meta])
    finally:
      self.unlock()
    self.log(f"backup {ident} taken ({trigger}{', by ' + by if by else ''}"
             f", {len(data)} bytes, digest {meta['digest'][:12]})"
             + (f"; retention removed {', '.join(removed)}" if removed
                else ""))
    return {"ok": True, **meta, "removed": removed}

  def prune(self, backups):
    """Remove what the retention says; the ids removed."""
    try:
      cfg = self.config()
    except Refused:
      return []
    gone = expired(backups, cfg["keep_last"], cfg["keep_days"],
                   self.sys.now())
    for ident in gone:
      self.remove_files(ident)
    return gone

  def remove_files(self, ident):
    """A backup's two files."""
    for ext in (SUFFIX, ".json"):
      try:
        os.unlink(self.path_of(ident, ext))
      except FileNotFoundError:
        pass

  def get(self, ident, by=""):
    """One backup's document, checked against the digest of its file."""
    path = self.path_of(ident)
    try:
      with open(path, "rb") as f:
        data = f.read()
      with open(self.path_of(ident, ".json"), encoding="utf-8") as f:
        meta = json.load(f)
    except (OSError, ValueError) as e:
      raise Refused(f"there is no backup {ident}") from e
    if meta.get("sha256") and \
        hashlib.sha256(data).hexdigest() != meta["sha256"]:
      raise Refused(f"backup {ident} is not the file that was written: "
                    "its SHA-256 differs")
    self.log(f"backup {ident} read{' by ' + by if by else ''}")
    host = re.sub(r"[^A-Za-z0-9.-]", "", meta.get("hostname", "")) or "f"
    return {"ok": True, **meta, "name": f"{host}-{ident}{SUFFIX}",
            "document": data.decode("utf-8")}

  def delete(self, ident, by=""):
    """Remove one backup."""
    path = self.path_of(ident)
    self.lock()
    try:
      if not os.path.exists(path):
        raise Refused(f"there is no backup {ident}")
      self.remove_files(ident)
    finally:
      self.unlock()
    self.log(f"backup {ident} deleted{' by ' + by if by else ''}")
    return {"ok": True, "id": ident, "message": f"{ident} deleted"}

  def set_config(self, by="", **changes):
    """Change the schedule or the retention, then the timer."""
    on, why_off = self.feature_on()
    if not on:
      raise Refused(why_off)
    try:
      cfg = self.config()
    except Refused:
      cfg = dict(DEFAULT_CONFIG)
    cfg.update({k: v for k, v in changes.items() if v is not None})
    cfg = check_config(cfg)
    self.write_config(cfg)
    self.log(f"schedule {cfg['schedule']} at {cfg['at']} ({cfg['day']}), "
             f"keep last {cfg['keep_last']}, {cfg['keep_days']} days"
             f"{', by ' + by if by else ''}")
    # The timer is root's to write: f-backup-schedule.service does it.
    rc, _, err = self.sys.run(
      ["systemctl", "start", "f-backup-schedule.service"], timeout=60)
    keep = []
    if cfg["keep_last"]:
      keep.append(f"the last {cfg['keep_last']}")
    if cfg["keep_days"]:
      keep.append(f"{cfg['keep_days']} days")
    result = {"ok": True, "config": cfg,
              "message": f"schedule {describe(cfg)}; keep "
                         f"{' and '.join(keep)}"}
    if rc != 0:
      result["warning"] = ("the schedule is written, and the timer was not "
                           f"changed: {err.strip()[:200]}")
    return result

  def reschedule(self):
    """Make the timer say what backup.yaml says (as root)."""
    cfg = self.config()
    on, _ = self.feature_on()
    dropin = os.path.join(self.paths.unit_dir, DROPIN)
    calendar = on_calendar(cfg) if on else ""
    if calendar:
      os.makedirs(os.path.dirname(dropin), exist_ok=True)
      with open(dropin, "w", encoding="utf-8") as f:
        f.write(render_dropin(cfg))
    else:
      try:
        os.unlink(dropin)
      except FileNotFoundError:
        pass
    self.sys.run(["systemctl", "daemon-reload"], timeout=120)
    if calendar:
      self.sys.run(["systemctl", "enable", TIMER], timeout=60)
      self.sys.run(["systemctl", "restart", TIMER], timeout=60)
    else:
      self.sys.run(["systemctl", "disable", "--now", TIMER], timeout=60)
    watch = on and cfg["schedule"] == "change"
    if watch:
      self.sys.run(["systemctl", "enable", "--now", CHANGE_PATH],
                   timeout=60)
    else:
      self.sys.run(["systemctl", "disable", "--now", CHANGE_PATH],
                   timeout=60)
    self.log(f"timer: {calendar or 'off'}; after a change: "
             f"{'on' if watch else 'off'}")
    return {"ok": True, "on_calendar": calendar, "after_change": watch}

  def run(self, trigger):
    """What f-backup@<trigger>.service does."""
    cfg = self.config()
    if trigger == "change":
      if cfg["schedule"] != "change":
        return {"ok": True, "skipped": "the schedule is not `change`"}
      self.sys.sleep(SETTLE_S)
      # What is kept is what was confirmed: a policy's window ends in
      # fd's memory and changes no file, so this waits for it here.
      waited = 0
      while self.window_open():
        if waited >= WINDOW_MOST_S:
          return {"ok": True, "skipped": "a change waited too long to be "
                  "confirmed"}
        self.sys.sleep(WINDOW_POLL_S)
        waited += WINDOW_POLL_S
      return self.take("change", if_changed=True)
    if trigger == "schedule":
      if cfg["schedule"] not in ("daily", "weekly"):
        return {"ok": True, "skipped": "no time schedule"}
      return self.take("schedule")
    raise Refused(f"a unit runs schedule or change, not {trigger}")

def describe(cfg):
  """A schedule in words."""
  if cfg["schedule"] == "daily":
    return f"daily at {cfg['at']}"
  if cfg["schedule"] == "weekly":
    return f"weekly on {cfg['day']} at {cfg['at']}"
  if cfg["schedule"] == "change":
    return "after every applied change"
  return "off"

def main(argv=None):
  """Parse the command line and do what it names."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--json", action="store_true", help="answer in JSON")
  ap.add_argument("--root", default="/", help=argparse.SUPPRESS)
  ap.add_argument("--by", default="", help="who asked")
  sub = ap.add_subparsers(dest="what", required=True)
  sub.add_parser("status", help="schedule, retention, stored backups")
  take = sub.add_parser("take", help="take a backup now")
  take.add_argument("--trigger", default="manual", choices=TRIGGERS)
  take.add_argument("--if-changed", action="store_true")
  get = sub.add_parser("get", help="one backup's document")
  get.add_argument("id")
  delete = sub.add_parser("delete", help="remove one backup")
  delete.add_argument("id")
  sched = sub.add_parser("schedule", help="when backups are taken")
  sched.add_argument("mode", choices=MODES)
  sched.add_argument("--at", default=None)
  sched.add_argument("--day", default=None)
  keep = sub.add_parser("keep", help="how many to keep, how long")
  keep.add_argument("--last", default=None)
  keep.add_argument("--days", default=None)
  run = sub.add_parser("run", help="what a unit runs")
  run.add_argument("trigger", choices=("schedule", "change"))
  sub.add_parser("reschedule", help="write the timer (as root)")
  args = ap.parse_args(argv)
  os.umask(0o077)
  b = Backups(Paths(args.root))
  try:
    if args.what == "status":
      result = b.status()
    elif args.what == "take":
      result = b.take(args.trigger, args.by, args.if_changed)
    elif args.what == "get":
      result = b.get(args.id, args.by)
    elif args.what == "delete":
      result = b.delete(args.id, args.by)
    elif args.what == "schedule":
      result = b.set_config(args.by, schedule=args.mode, at=args.at,
                            day=args.day)
    elif args.what == "keep":
      result = b.set_config(args.by, keep_last=args.last,
                            keep_days=args.days)
    elif args.what == "run":
      result = b.run(args.trigger)
    else:
      result = b.reschedule()
  except Refused as e:
    result = {"ok": False, "error": str(e)}
  if args.json:
    print(json.dumps(result, sort_keys=True))
  elif args.what == "get" and result.get("ok"):
    print(result["document"], end="")
  else:
    print(json.dumps(result, indent=1, sort_keys=True))
  return 0 if result.get("ok", True) else 1

if __name__ == "__main__":
  sys.exit(main())
