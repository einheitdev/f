"""f-update: versions, apt's text, and the state machine on a fake box.

The fake box keeps what dpkg would (the installed version), what apt's
cache holds, which units run and what fd says, and answers the
commands the updater runs from that. The state machine is driven
through its own entry points (request, run, expire) as f-confd and the
timer drive it, and every refusal the brief names has a test that
would pass if the refusal were missing only by accident.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess

import pytest

import f_update as fu

# -- Versions ----------------------------------------------------------

PAIRS = [
  ("0.17.0-1", "0.17.1-1"), ("0.17.0~dev-1", "0.17.0-1"),
  ("0.17.0-1", "0.17.0-2"), ("1:0.1-1", "0.99-1"), ("0.9-1", "0.10-1"),
  ("1.0~rc1-1", "1.0-1"), ("1.0a-1", "1.0b-1"), ("1.0-1", "1.0+b1-1"),
  ("1.0~~-1", "1.0~-1"), ("0.17.0-1", "0.17.0-1"), ("2.0", "2.0-0"),
  ("1.0.0-1", "1.0-1"), ("0.0010-1", "0.10-1"),
]

@pytest.mark.parametrize("a,b", PAIRS)
def test_compare_versions_agrees_with_dpkg(a, b):
  want = None
  if shutil.which("dpkg"):
    lt = subprocess.run(["dpkg", "--compare-versions", a, "lt", b],
                        check=False).returncode == 0
    eq = subprocess.run(["dpkg", "--compare-versions", a, "eq", b],
                        check=False).returncode == 0
    want = -1 if lt else (0 if eq else 1)
  got = fu.compare_versions(a, b)
  assert got == -fu.compare_versions(b, a)
  if want is not None:
    assert got == want, (a, b)

def test_a_dev_build_orders_before_its_release():
  assert fu.compare_versions("0.17.0~dev-1", "0.17.0-1") < 0
  assert fu.compare_versions("0.17.0~dev-1", "0.16.0-1") > 0

CHANGELOG = """# Changelog

## [Unreleased]

### Added

- the next thing

## [0.17.1] - 2026-12-10

### Fixed

- a fix

## [0.17.0] - 2026-12-08

- older

[0.17.1]: https://example/0.17.1
"""

def test_changelog_section_by_version():
  assert fu.changelog_section(CHANGELOG, "0.17.1-1") == \
    "### Fixed\n\n- a fix"
  assert fu.changelog_section(CHANGELOG, "0.17.0~dev-1") == \
    "### Added\n\n- the next thing"
  assert fu.changelog_section(CHANGELOG, "0.17.0-1") == "- older"
  assert fu.changelog_section(CHANGELOG, "9.9.9-1") == ""

def test_a_long_section_is_cut_and_says_so():
  text = "## [1.0.0]\n\n" + "\n".join("- line %d" % i for i in range(999))
  got = fu.changelog_section(text, "1.0.0-1", most=200)
  assert len(got) < 240 and got.endswith("(cut short)")

# -- apt's text ----------------------------------------------------------

POLICY = """f-firewall:
  Installed: 0.17.0~dev-1
  Candidate: 0.17.0~dev-1
  Version table:
     0.17.1-1 500
        500 http://10.0.2.2:8090/repo stable/main amd64 Packages
 *** 0.17.0~dev-1 500
        500 http://10.0.2.2:8090/repo stable/main amd64 Packages
        100 /var/lib/dpkg/status
     0.16.0-1 500
        500 http://elsewhere.example/repo stable/main amd64 Packages
"""

def test_policy_lists_what_the_repository_serves():
  installed, versions = fu.parse_policy(POLICY, "http://10.0.2.2:8090/repo/")
  assert installed == "0.17.0~dev-1"
  assert versions == ["0.17.1-1", "0.17.0~dev-1"]

def test_records_keep_a_multiline_field():
  text = ("Package: f-firewall\nVersion: 0.17.1-1\nSize: 10\n"
          "Changes: ### Fixed\n .\n - a fix\n\nPackage: f-firewall\n"
          "Version: 0.17.0-1\n")
  recs = fu.parse_records(text)
  assert recs[0]["Changes"] == "### Fixed\n\n- a fix"
  assert recs[1]["Version"] == "0.17.0-1"

def test_listen_addresses_leave_out_the_redirect():
  ss = ('LISTEN 0 4096 10.9.8.15:443 0.0.0.0:* users:(("einheit-f-ui",'
        'pid=9,fd=7))\nLISTEN 0 4096 10.9.8.15:80 0.0.0.0:* users:(('
        '"einheit-f-ui",pid=9,fd=8))\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:* '
        'users:(("sshd",pid=1,fd=3))\n')
  assert fu.listen_addresses(ss) == [("10.9.8.15", 443)]

def test_confd_pending_and_security_counts():
  assert fu.parse_confd_pending("NEXT_REV 4\nPENDING 1 3 1700000000000 4\n")\
    == (True, 1700000000000, 4)
  assert fu.parse_confd_pending("PENDING 0 0 0 0\n")[0] is False
  sim = ("Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/"
         "stable-security [amd64])\nInst tzdata [a] (b Debian:13.2/stable "
         "[all])\n")
  assert fu.count_security_updates(sim) == 1

def test_config_defaults_and_refusals(tmp_path):
  path = tmp_path / "update.yaml"
  assert fu.load_config(str(path))["channel"] == "stable"
  path.write_text("channel: testing\n")
  assert fu.load_config(str(path))["channel"] == "testing"
  for bad in ("channel: nightly\n", "mirror: x\n",
              "repository: ftp://x\n", "window: soon\n"):
    path.write_text(bad)
    with pytest.raises(fu.Refused):
      fu.load_config(str(path))

def test_the_source_pins_its_key():
  cfg = {"channel": "stable", "repository": "https://einheit.dev/repo",
         "key": "/usr/share/keyrings/einheit-archive-keyring.asc",
         "window": 10}
  text = fu.render_sources(cfg)
  assert "Signed-By: /usr/share/keyrings/einheit-archive-keyring.asc" in text
  assert "Suites: stable" in text
  assert '"f-firewall"' in fu.render_apt_conf()

def test_the_deadline_runs_the_kept_copy():
  timer, service = fu.render_deadline_units(
    0, "/var/lib/f/update/keep/f-update", "/var/lib/f/update")
  assert "OnCalendar=1970-01-01 00:00:00 UTC" in timer
  assert "Persistent=true" in timer and "OnBootSec=" in timer
  assert "keep/f-update --state-dir /var/lib/f/update expire" in service

# -- A fake box -------------------------------------------------------------

REPO = "http://10.0.2.2:8090/repo"

def _without_options(argv):
  """`argv` without apt's `-o NAME=VALUE` pairs."""
  out, skip = [], False
  for a in argv:
    if skip:
      skip = False
    elif a == "-o":
      skip = True
    else:
      out.append(a)
  return out

class FakeBox(fu.System):
  """dpkg, apt, systemd and fd, as far as the updater asks them."""

  def __init__(self, root):
    self.root = root
    self.t = 1_000_000.0
    self.installed = "0.17.0-1"
    self.served = ["0.17.0-1", "0.17.1-1"]
    # The versions served as f's packages of 0.17 and after: the
    # metapackage and the packages it depends on. Any other version is
    # f-firewall alone, as before.
    self.split = set()
    # The packages beside f-firewall on the box, at its version.
    self.others = set()
    self.features = "updates on profile\n"
    self.active = {"fd.service", "f-confd.service", "einheit-f-ui.service"}
    self.policy_pending = False
    self.broken = set()
    self.calls = []
    self.exe = {"fd.service": "old", "f-confd.service": "old",
                "einheit-f-ui.service": "old"}
    self.unit_started = 0
    # The arguments of each `apt-get install` that installed.
    self.installs = []
    self.apt_update_error = False
    # fd after its start limit: down until it is started again.
    self.fd_failed = False
    # The bundle fd's status names as running: None is what `current`
    # names, as an fd that keeps it up to date reports; a name is what
    # an older fd reported after a reload, the bundle it started with.
    self.fd_says = None
    # The bundle a started fd falls back to, '' when it loads `current`.
    self.fd_falls_back_to = ""
    self.fd_degraded = False
    # A broken fd that fails the way a refused load does: its starts are
    # counted by the bundle guard, which then quarantines the bundle,
    # and an fd started with the bundle quarantined does not come up.
    self.trips_guard = False
    # What `fwl upgrade-policy` answers, and the state file's `pending`
    # each run of it saw.
    self.upgrade_answer = (0, "")
    self.upgrade_saw_pending = []

  def now(self):
    return self.t

  def sleep(self, s):
    self.t += s

  def at(self, path):
    return os.path.join(self.root, path.lstrip("/"))

  def packages_at(self, version):
    """The packages the repository has at `version`."""
    return list(fu.PACKAGES) if version in self.split else [fu.META]

  def deb_version(self, path):
    name = os.path.basename(path)
    return name.split("_")[1].replace("%3a", ":").rsplit(".deb", 1)[0] \
      .split("_")[0]

  def healthy(self):
    return not (self.broken & {self.installed, "*"})

  def https_status(self, host, port):
    return 200 if "einheit-f-ui.service" in self.active else None

  def exe_inode(self, pid):
    return (1, hash(self.exe[{1: "fd.service", 2: "f-confd.service",
                              3: "einheit-f-ui.service"}[pid]]))

  def file_inode(self, path):
    return (1, hash("new"))

  def run(self, argv, timeout=600, env=None, cwd=None):
    self.calls.append(list(argv))
    cmd = " ".join(argv)
    if argv[:2] == ["f-sysconf", "features"]:
      return 0, self.features
    if argv[0] == "dpkg-query":
      if self.installed and (argv[-1] == fu.META or argv[-1] in self.others):
        return 0, f"install ok installed\t{self.installed}"
      return 1, ""
    if argv[0] == "dpkg-deb" and argv[1] == "-f":
      return 0, self.deb_version(argv[2]) + "\n"
    if argv[:2] == ["fctl", "status"]:
      j = {"policy_unconfirmed": self.policy_pending,
           "bundle": {"running": self.fd_says or os.readlink(
             self.at("/var/lib/f/compiled/current"))}}
      if self.fd_degraded:
        j["bundle"].update(degraded=True,
                           reason="current did not load; falling back")
      if self.policy_pending:
        j.update(policy_revert_in_s=120, policy_pending_by="alice")
      return 0, json.dumps(j)
    if argv[:2] == ["fctl", "health"]:
      return (0, "") if self.healthy() else (1, "")
    if argv[:2] == ["systemctl", "is-active"]:
      unit = argv[2]
      if unit == "f-update.service":
        return 3, "inactive"
      # fd runs the program it was started with: it goes down when it
      # is restarted with a broken one, not when one is unpacked.
      ok = unit in self.active and not (unit == "fd.service" and
                                        self.fd_failed)
      return (0, "active") if ok else (3, "failed")
    if argv[:2] == ["systemctl", "show"]:
      return 0, str({"fd.service": 1, "f-confd.service": 2,
                     "einheit-f-ui.service": 3}.get(argv[-1], 0))
    if argv[:2] == ["systemctl", "restart"]:
      self.exe[argv[2]] = "new" if argv[2] in self.exe else ""
      if argv[2] == "fd.service":
        guard = self.at("/var/lib/f/compiled/.load-attempt.json")
        if self.trips_guard and not self.healthy():
          with open(guard, "w", encoding="utf-8") as f:
            json.dump({"version": "v-1", "attempts": 2,
                       "first_s": int(self.t), "last_s": int(self.t),
                       "last_error": "LoadZoneBundle: refused"}, f)
        self.fd_failed = not self.healthy() or os.path.exists(guard)
        # A started fd says what it loaded.
        self.fd_says = self.fd_falls_back_to or None
        self.fd_degraded = bool(self.fd_falls_back_to)
      return 0, ""
    if argv[:3] == ["systemctl", "start", "--no-block"]:
      self.unit_started += 1
      return 0, ""
    if argv[0] == "systemctl":
      return 0, ""
    if argv[:2] == ["ip", "-o"]:
      return 0, "2: wan0: <UP> xdp\n3: lan0: <UP> xdp\n"
    if argv[0] == "ss":
      return 0, ('LISTEN 0 1 10.9.8.15:443 0.0.0.0:* users:(("einheit-f-ui"'
                 ',pid=3,fd=7))\n')
    if argv[0] == "einheit-f":
      return (0, "") if "f-confd.service" in self.active else (1, "")
    if argv[:2] == ["apt-get", "update"]:
      return (100, "E: The repository is not signed.") \
        if self.apt_update_error else (0, "Hit:1 " + REPO)
    if argv[:2] == ["apt-cache", "policy"]:
      lines = [f"f-firewall:\n  Installed: {self.installed}\n"
               "  Version table:"]
      for v in self.served:
        lines.append(f"     {v} 500\n        500 {REPO} stable/main amd64 "
                     "Packages")
      return 0, "\n".join(lines) + "\n"
    argv = _without_options(argv)
    if argv[:2] == ["apt-cache", "show"]:
      pkg, v = argv[2].split("=", 1)
      if pkg not in self.packages_at(v):
        return 100, f"E: No packages found ({pkg} {v})"
      path = self.at(f"/var/cache/apt/archives/{pkg}_{v}_amd64.deb")
      sha = fu.sha256_file(path) if os.path.exists(path) else \
        fu.hashlib.sha256(f"deb {pkg} {v}".encode()).hexdigest()
      return 0, (f"Package: {pkg}\nVersion: {v}\nSize: 42\n"
                 f"SHA256: {sha}\nChanges: - what {v} changed\n")
    if argv[:2] == ["apt-get", "install"] and "-d" in argv:
      for spec in [a for a in argv if "=" in a and not a.startswith("-")]:
        pkg, v = spec.split("=", 1)
        if v not in self.served or pkg not in self.packages_at(v):
          return 100, f"E: Version '{v}' for '{pkg}' was not found"
        path = self.at(f"/var/cache/apt/archives/{pkg}_{v}_amd64.deb")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
          f.write(f"deb {pkg} {v}")
      return 0, ""
    if argv[:2] == ["apt-get", "download"]:
      pkg, v = argv[-1].split("=", 1)
      if v not in self.served:
        return 100, "E: not found"
      with open(os.path.join(cwd, f"{pkg}_{v}_amd64.deb"), "w",
                encoding="utf-8") as f:
        f.write(f"deb {pkg} {v}")
      return 0, ""
    if argv[:2] == ["apt-get", "install"]:
      self.installs.append([a for a in argv[2:] if not a.startswith("-")
                            and a != "Dpkg::Options::=--force-confold"
                            and a != "Dpkg::Options::=--force-confdef"])
      what = argv[-1]
      v = self.deb_version(what) if what.endswith(".deb") else \
        what.split("=", 1)[1]
      self.installed = v
      # A version of one package is a box of one; of the set, the set.
      self.others = set(fu.PACKAGES[1:]) if v in self.split else set()
      # What the postinst does: f-confd and the console restart, fd is
      # left running the old program.
      self.exe["f-confd.service"] = "new"
      self.exe["einheit-f-ui.service"] = "new"
      self.exe["fd.service"] = "stale"
      if "etc-change" in self.broken:
        with open(self.at("/etc/f/added-by-new.yaml"), "w",
                  encoding="utf-8") as f:
          f.write("x")
        with open(self.at("/etc/f/rules.fw"), "a", encoding="utf-8") as f:
          f.write("# the new version touched this\n")
      return 0, f"Setting up f-firewall ({v}) ..."
    if argv[0] in ("apt-mark", "apt-config"):
      return 0, ""
    if argv[:2] == ["apt-get", "-s"]:
      return 0, ""
    if argv[:2] == ["fwl", "upgrade-policy"]:
      state = argv[argv.index("--update-state") + 1]
      with open(state, encoding="utf-8") as f:
        self.upgrade_saw_pending.append(json.load(f).get("pending"))
      return self.upgrade_answer
    raise AssertionError(f"unexpected command: {cmd}")

@pytest.fixture(name="box")
def fixture_box(tmp_path):
  root = tmp_path / "root"
  for d in ("etc/f", "var/lib/f/ui", "var/lib/f/confd",
            "var/lib/f/compiled/v-1", "usr/share/keyrings",
            "etc/systemd/system", "etc/apt/sources.list.d",
            "etc/apt/apt.conf.d", "var/cache/apt/archives"):
    (root / d).mkdir(parents=True)
  (root / "etc/f/rules.fw").write_text("zone lan { default drop }\n")
  (root / "etc/f/system.yaml").write_text("zones: {}\n")
  (root / "var/lib/f/ui/prefs.json").write_text("{}\n")
  (root / "var/lib/f/compiled/current").symlink_to("v-1")
  (root / "usr/share/keyrings/test.asc").write_text("KEY\n")
  (root / "etc/f/update.yaml").write_text(
    f"repository: {REPO}\nkey: /usr/share/keyrings/test.asc\n")
  script = tmp_path / "f_update_copy.py"
  script.write_text("# the updater\n")
  fake = FakeBox(str(root))
  up = fu.Updater(fu.Paths(str(root)), fake, script=str(script),
                  out=open(os.devnull, "w", encoding="utf-8"))
  return fake, up, root

def ask(up, verb, version="", **kw):
  """What f-confd does: request, then the unit runs."""
  out = up.request(verb, version, by="alice", **kw)
  assert out["ok"]
  return up.run()

def test_check_writes_the_source_and_finds_the_newer_version(box):
  fake, up, root = box
  res = ask(up, "check")
  assert res["ok"], res
  src = (root / "etc/apt/sources.list.d/einheit-f.sources").read_text()
  assert f"URIs: {REPO}" in src and "Signed-By: /usr/share/keyrings/test" \
    in src
  assert (root / "etc/apt/apt.conf.d/51einheit-f").exists()
  assert ["apt-mark", "hold", "f-firewall"] in fake.calls
  update = [c for c in fake.calls if c[:2] == ["apt-get", "update"]][0]
  assert any("SourceList=" in a and a.endswith("einheit-f.sources")
             for a in update), "apt update is limited to f's source"
  st = up.status()
  assert st["available"]["version"] == "0.17.1-1"
  assert st["available"]["changes"] == "- what 0.17.1-1 changed"
  assert st["phase"] == "idle" and st["history"][0]["verb"] == "check"

def test_check_without_a_key_is_refused(box):
  fake, up, root = box
  (root / "usr/share/keyrings/test.asc").unlink()
  res = ask(up, "check")
  assert not res["ok"] and "no repository key" in res["error"]
  assert not [c for c in fake.calls if c[:2] == ["apt-get", "update"]]

def test_a_failed_check_says_why(box):
  fake, up, _ = box
  fake.apt_update_error = True
  res = ask(up, "check")
  assert res["outcome"] == "failed" and "not signed" in res["message"]
  assert up.status()["last_check"]["ok"] is False

def test_nothing_newer(box):
  fake, up, _ = box
  fake.served = ["0.17.0-1"]
  ask(up, "check")
  assert up.status()["available"] is None

def test_feature_off_refuses_everything(box):
  fake, up, _ = box
  fake.features = "updates off profile\n"
  with pytest.raises(fu.Refused, match="turned off"):
    up.request("check", by="alice")

def test_apply_installs_checks_and_opens_the_window(box):
  fake, up, root = box
  ask(up, "check")
  res = ask(up, "apply", window=5)
  assert res["ok"] and res["outcome"] == "installed", res
  st = up.status()
  assert st["phase"] == "confirming"
  assert st["installed"] == "0.17.1-1"
  p = st["pending"]
  assert (p["from"], p["to"], p["by"]) == ("0.17.0-1", "0.17.1-1", "alice")
  assert p["deadline_s"] == int(fake.t) + 300 and p["left_s"] == 300
  # The way back is on the box: the old package, and the old updater
  # that the deadline runs.
  keep = root / "var/lib/f/update/keep"
  assert (keep / "f-firewall_0.17.0-1.deb").exists()
  assert (keep / "f-update").read_text() == "# the updater\n"
  timer = (root / "etc/systemd/system/f-update-deadline.timer").read_text()
  assert "OnCalendar=" in timer
  assert ["systemctl", "enable", "f-update-deadline.timer"] in fake.calls
  # fd ran the old program after the install, and was restarted.
  assert ["systemctl", "restart", "fd.service"] in fake.calls
  assert list(root.glob("var/lib/f/update/backups/*.tar.gz"))

def test_confirm_keeps_it(box):
  fake, up, root = box
  ask(up, "check")
  ask(up, "apply")
  res = ask(up, "confirm")
  assert res["outcome"] == "confirmed"
  st = up.status()
  assert st["phase"] == "idle" and st["pending"] is None
  assert st["installed"] == "0.17.1-1"
  assert not (root / "etc/systemd/system/f-update-deadline.timer").exists()
  keep = sorted(p.name for p in (root / "var/lib/f/update/keep").iterdir())
  assert keep == ["f-firewall_0.17.1-1.deb", "f-update"]
  # Expiry after a confirm does nothing.
  assert up.expire()["message"] == "nothing is waiting"

def test_confirm_then_rewrites_what_0170s_firstboot_wrote(box):
  """`fwl upgrade-policy` is skipped by fd.service's start while the
  update is checked and waits to be confirmed (the check holds the
  policy to the one it was): it runs once the update is kept, with the
  update no longer pending, and what it says is journalled."""
  fake, up, root = box
  lines = []
  up.out = _Lines(lines)
  fake.upgrade_answer = (0, "/etc/f/rules.fw:76: rewritten ...\n")
  ask(up, "check")
  ask(up, "apply")
  assert not [c for c in fake.calls if c[:2] == ["fwl", "upgrade-policy"]]
  ask(up, "confirm")
  runs = [c for c in fake.calls if c[:2] == ["fwl", "upgrade-policy"]]
  assert runs == [["fwl", "upgrade-policy", "--config",
                   str(root / "etc/f/fd.yaml"), "--update-state",
                   str(root / "var/lib/f/update/state.json")]]
  assert fake.upgrade_saw_pending == [None]
  assert "f-update: /etc/f/rules.fw:76: rewritten ...\n" in lines

def test_a_confirm_stands_when_the_rewrite_cannot_be_made(box):
  fake, up, root = box
  lines = []
  up.out = _Lines(lines)
  fake.upgrade_answer = (127, "fwl: not found")
  ask(up, "check")
  ask(up, "apply")
  res = ask(up, "confirm")
  assert res["outcome"] == "confirmed"
  assert "f-update: fwl upgrade-policy: exit 127\n" in lines

class _Lines:
  """A file that keeps what is printed to it."""

  def __init__(self, lines):
    self.lines = lines

  def write(self, text):
    if text.strip():
      self.lines.append(text if text.endswith("\n") else text + "\n")

  def flush(self):
    pass

def test_no_confirm_rolls_back_with_etc_f_as_it_was(box):
  fake, up, root = box
  fake.broken.add("etc-change")
  before_rules = (root / "etc/f/rules.fw").read_text()
  ask(up, "check")
  # The new version changed /etc/f; the check compares the policy file,
  # so leave it as it was for the check and change it afterwards.
  fake.broken.discard("etc-change")
  ask(up, "apply")
  (root / "etc/f/added-by-new.yaml").write_text("x")
  (root / "etc/f/rules.fw").write_text("changed in the window\n")
  assert up.expire()["message"].endswith("s left")
  fake.t += 10 * 60 + 1
  res = up.expire()
  assert res["outcome"] == "rolled-back", res
  assert fake.installed == "0.17.0-1"
  assert (root / "etc/f/rules.fw").read_text() == before_rules
  assert not (root / "etc/f/added-by-new.yaml").exists()
  st = up.status()
  assert st["phase"] == "idle" and st["last"]["outcome"] == "rolled-back"
  assert "nobody confirmed it within 10 minutes" in st["last"]["message"]
  assert not (root / "etc/systemd/system/f-update-deadline.timer").exists()

def test_a_failed_health_check_rolls_back_at_once(box):
  fake, up, _ = box
  fake.broken.add("0.17.1-1")
  ask(up, "check")
  start = fake.t
  res = ask(up, "apply")
  assert res["outcome"] == "rolled-back", res
  assert "fd is not filtering" in res["message"] or \
    "fd.service is not active" in res["message"]
  assert fake.installed == "0.17.0-1"
  assert up.status()["phase"] == "idle"
  # systemd gave up on fd: the check did not wait out its two minutes.
  assert "fd.service has failed" in res["message"]
  assert fake.t - start < 60
  # fd hit its start limit with the broken version: the rollback
  # started it again, and the box ended healthy.
  assert not fake.fd_failed
  assert ["systemctl", "reset-failed", "fd.service"] in fake.calls

def test_a_unit_that_dies_after_starting_is_caught(box):
  fake, up, _ = box
  ask(up, "check")
  real = fake.healthy
  since = {}

  def healthy():
    # Healthy for five seconds after the install, dead afterwards: what
    # a daemon that starts and then crashes looks like.
    if fake.installed == "0.17.1-1":
      since.setdefault("t", fake.t)
      return fake.t - since["t"] < 5
    return real()
  fake.healthy = healthy
  res = ask(up, "apply")
  assert res["outcome"] == "rolled-back", res
  assert fake.installed == "0.17.0-1"

def test_rollback_now(box):
  fake, up, _ = box
  ask(up, "check")
  ask(up, "apply")
  res = ask(up, "rollback")
  assert res["outcome"] == "rolled-back"
  assert "alice asked for it" in res["message"]
  assert fake.installed == "0.17.0-1"

def test_bundle_expectation_is_what_current_named_before():
  before = {"current": "20261209T104344Z", "bundle": "v-20261208T200507Z"}
  now = "20261209T104344Z"

  def fd(running, **guard):
    return {"bundle": {"running": running, **guard}}
  # A restarted fd runs what `current` named: healthy, whatever an older
  # fd said before it was restarted.
  assert fu.bundle_problems(before, fd(now), now) == []
  # An fd that was not restarted still says the bundle it started with.
  assert fu.bundle_problems(before, fd("v-20261208T200507Z"), now) == []
  # Anything else is not the policy that ran.
  problems = fu.bundle_problems(before, fd("20261209T110000Z"), now)
  assert problems == ["fd runs bundle 20261209T110000Z, not "
                      "20261209T104344Z, the one it ran before the update"]
  # `current` moved: the next start loads another policy.
  problems = fu.bundle_problems(before, fd(now), "v-20261208T200507Z")
  assert len(problems) == 1 and problems[0].startswith(
    "v-20261208T200507Z is the bundle fd loads at its next start, not "
    "20261209T104344Z")
  # A fallback to the bundle it reported before is caught by `degraded`.
  problems = fu.bundle_problems(
    before, fd("v-20261208T200507Z", degraded=True, reason="quarantined"),
    now)
  assert problems == ["fd fell back to another bundle: quarantined"]
  # A box that was already degraded is not blamed on the update.
  assert fu.bundle_problems(
    {**before, "degraded": True},
    fd("v-20261208T200507Z", degraded=True), now) == []
  # A policy change made while the update ran is named as such.
  problems = fu.bundle_problems(
    before, {**fd("20261209T110000Z"), "policy_unconfirmed": True,
             "policy_pending_by": "bob"}, now)
  assert problems[-1] == ("a policy change by bob was applied during the "
                          "update and waits to be confirmed")

def test_a_bundle_fd_compiled_again_from_the_one_before_is_that_one():
  # The new fwd's start compiled the policy again with the new fwl
  # (f/recompile.h): `current` and the running bundle name the new
  # directory, and fwd says which one it was compiled from.
  before = {"current": "20261209T104344Z", "bundle": "20261209T104344Z"}
  again = {"state": "recompiled", "from": "20261209T104344Z",
           "to": "20261224T150000Z"}
  fd = {"bundle": {"running": "20261224T150000Z"}, "recompile": again}
  assert fu.bundle_problems(before, fd, "20261224T150000Z") == []
  # Compiled from another bundle than the one that ran: not accepted.
  other = {**fd, "recompile": {**again, "from": "20261201T000000Z"}}
  assert fu.bundle_problems(before, other, "20261224T150000Z")
  # A recompile that failed leaves the bundle that ran, as before.
  failed = {"bundle": {"running": "20261209T104344Z"},
            "recompile": {"state": "failed", "from": "20261209T104344Z"}}
  assert fu.bundle_problems(before, failed, "20261209T104344Z") == []
  # `current` moved on again after the recompile: not the policy.
  assert fu.bundle_problems(before, fd, "20261224T160000Z")
  # Without fwd's word for it, a new name is a new policy.
  plain = {"bundle": {"running": "20261224T150000Z"}}
  assert fu.bundle_problems(before, plain, "20261224T150000Z")

def test_apply_tells_fd_its_check_accepts_a_recompile(box):
  _, up, root = box
  ask(up, "check")
  ask(up, "apply")
  state = json.loads(
    (root / "var/lib/f/update/state.json").read_text(encoding="utf-8"))
  assert state["pending"]["recompile"] is True

def test_without_a_current_only_what_fd_said_is_expected():
  before = {"current": "", "bundle": "v-1"}
  assert fu.bundle_problems(before, {"bundle": {"running": "v-1"}}, "") == []
  assert fu.bundle_problems(before, {"bundle": {"running": "v-2"}}, "")
  assert fu.bundle_problems({}, {"bundle": {"running": "v-2"}}, "") == []

def _policy_changed_since_fd_started(fake, root):
  """What the owner's box had: fd started with v-1, a policy change was
  applied and confirmed (v-2, `current`), and fd's status still named
  v-1, as an fd before the fix did."""
  (root / "var/lib/f/compiled/v-2").mkdir()
  (root / "var/lib/f/compiled/current").unlink()
  (root / "var/lib/f/compiled/current").symlink_to("v-2")
  fake.fd_says = "v-1"

def test_an_update_after_a_confirmed_policy_change_is_healthy(box):
  fake, up, root = box
  _policy_changed_since_fd_started(fake, root)
  ask(up, "check")
  res = ask(up, "apply")
  assert res["outcome"] == "installed", res
  assert ["systemctl", "restart", "fd.service"] in fake.calls
  assert ask(up, "confirm")["outcome"] == "confirmed"
  assert os.readlink(root / "var/lib/f/compiled/current") == "v-2"

def test_a_rollback_after_a_confirmed_policy_change_ends_healthy(box):
  fake, up, root = box
  _policy_changed_since_fd_started(fake, root)
  ask(up, "check")
  ask(up, "apply")
  res = ask(up, "rollback")
  assert res["outcome"] == "rolled-back", res
  assert fake.installed == "0.17.0-1"

def test_a_broken_version_rolled_back_after_a_policy_change(box):
  fake, up, root = box
  _policy_changed_since_fd_started(fake, root)
  fake.broken.add("0.17.1-1")
  ask(up, "check")
  res = ask(up, "apply")
  assert res["outcome"] == "rolled-back", res
  assert "runs bundle" not in res["message"]

def test_a_new_fd_that_falls_back_is_rolled_back(box):
  fake, up, root = box
  _policy_changed_since_fd_started(fake, root)
  fake.fd_falls_back_to = "v-1"
  ask(up, "check")
  res = ask(up, "apply")
  assert res["outcome"] in ("rolled-back", "rollback-failed"), res
  assert "fd fell back to another bundle: current did not load" in \
    res["message"]

def test_refused_while_a_policy_change_is_pending(box):
  fake, up, _ = box
  ask(up, "check")
  fake.policy_pending = True
  with pytest.raises(fu.Refused, match="policy change by alice"):
    up.request("apply", by="bob")
  assert not [c for c in fake.calls
              if c[:2] == ["apt-get", "install"] and "-d" not in c]

def test_refused_while_a_network_change_is_pending(box):
  fake, up, root = box
  ask(up, "check")
  deadline_ms = int((fake.t + 90) * 1000)
  (root / "var/lib/f/confd/confd.state").write_text(
    f"NEXT_REV 3\nPENDING 1 2 {deadline_ms} 3\n")
  with pytest.raises(fu.Refused, match="network change .revision 3"):
    up.request("apply", by="bob")

def test_a_window_that_opens_after_the_request_still_refuses(box):
  fake, up, _ = box
  ask(up, "check")
  assert up.request("apply", by="bob")["ok"]
  fake.policy_pending = True
  res = up.run()
  assert not res["ok"] and "policy change" in res["error"]
  assert fake.installed == "0.17.0-1"
  assert up.status()["phase"] == "idle"

def test_one_update_at_a_time(box):
  _, up, _ = box
  ask(up, "check")
  assert up.request("apply", by="alice")["ok"]
  # Queued, not yet run: a second ask is refused.
  other = fu.Updater(up.paths, up.sys, script=up.script, out=up.out)
  other.unit_running = lambda: True
  with pytest.raises(fu.Refused, match="running now"):
    other.request("check", by="bob")
  # And while the worker holds the lock.
  assert up.lock(block=False)
  try:
    with pytest.raises(fu.Refused, match="running now"):
      other.request("check", by="bob")
  finally:
    up.unlock()

def test_another_apply_waits_for_the_confirm(box):
  _, up, _ = box
  ask(up, "check")
  ask(up, "apply")
  with pytest.raises(fu.Refused, match="waiting to be confirmed"):
    up.request("apply", "0.17.1-1", by="bob")

def test_apply_needs_a_version_and_not_the_installed_one(box):
  _, up, _ = box
  with pytest.raises(fu.Refused, match="no newer version"):
    up.request("apply", by="bob")
  with pytest.raises(fu.Refused, match="is the version installed"):
    up.request("apply", "0.17.0-1", by="bob")

def test_confirm_with_nothing_pending(box):
  _, up, _ = box
  with pytest.raises(fu.Refused, match="no update is waiting"):
    up.request("confirm", by="bob")

def test_no_way_back_refuses_the_apply(box):
  fake, up, _ = box
  fake.installed = "0.16.9-1"
  ask(up, "check")
  res = ask(up, "apply", "0.17.1-1")
  assert not res["ok"] and "no way back" in res["error"]
  assert fake.installed == "0.16.9-1"
  st = up.status()
  assert st["phase"] == "idle" and st["pending"] is None

def test_a_failed_install_rolls_back(box):
  fake, up, _ = box
  ask(up, "check")
  real = fake.run

  def run(argv, **kw):
    if argv[:2] == ["apt-get", "install"] and argv[-1] == \
        "f-firewall=0.17.1-1" and "-d" not in argv:
      fake.calls.append(list(argv))
      return 100, "E: Sub-process /usr/bin/dpkg returned an error code (1)"
    return real(argv, **kw)
  fake.run = run
  res = ask(up, "apply")
  assert res["outcome"] == "rolled-back"
  assert "the install failed" in res["message"]

def test_every_apt_get_that_locks_dpkg_waits_for_the_lock(box):
  """apt-daily or unattended-upgrades holding dpkg's lock delays an
  update instead of failing it."""
  fake, up, _ = box
  ask(up, "check")
  res = ask(up, "apply")
  assert res["ok"], res
  apt = [c for c in fake.calls if c[0] == "apt-get" and "-s" not in c
         and c[1] != "download"]
  assert {c[1] for c in apt} == {"update", "install"}
  for c in apt:
    i = c.index("DPkg::Lock::Timeout=300")
    assert c[i - 1] == "-o"

def test_the_download_is_held_to_the_signed_index(box):
  fake, up, _ = box
  ask(up, "check")
  real = fake.run

  def run(argv, **kw):
    out = real(argv, **kw)
    if argv[:2] == ["apt-cache", "show"]:
      return 0, out[1].replace("SHA256: ", "SHA256: 00")
    return out
  fake.run = run
  res = ask(up, "download")
  assert not res["ok"] and "not the package the signed index" in res["error"]

def test_channel_rewrites_the_source(box):
  _, up, root = box
  ask(up, "check")
  assert up.request("channel", by="alice", channel="testing")["ok"]
  up.run()
  assert "Suites: testing" in (
    root / "etc/apt/sources.list.d/einheit-f.sources").read_text()
  assert "channel: testing" in (root / "etc/f/update.yaml").read_text()
  with pytest.raises(fu.Refused):
    up.request("channel", by="alice", channel="nightly")

def test_a_stuck_worker_is_unstuck_by_a_rollback_request(box):
  fake, up, _ = box
  ask(up, "check")
  ask(up, "apply")
  st = up.read_state()
  st["phase"] = "applying"
  up.write_state(st)
  with pytest.raises(fu.Refused, match="stopped while applying"):
    up.request("check", by="bob")
  assert up.request("rollback", by="bob")["ok"]
  assert up.run()["outcome"] == "rolled-back"
  assert fake.installed == "0.17.0-1"

def test_the_answer_is_json_alone(tmp_path, capsys, monkeypatch):
  """f-confd reads stdout as JSON: every step goes to stderr."""
  monkeypatch.setattr(fu.System, "run", lambda self, argv, **kw: (127, ""))
  assert fu.main(["--json", "--root", str(tmp_path), "--state-dir",
                  str(tmp_path / "st"), "request", "check"]) == 1
  out = capsys.readouterr()
  assert json.loads(out.out)["ok"] is False
  up = fu.Updater(fu.Paths(str(tmp_path)), fu.System())
  up.log("a step")
  out = capsys.readouterr()
  assert out.out == "" and "a step" in out.err

def test_status_has_what_the_page_shows(box):
  _, up, _ = box
  st = up.status()
  for key in ("installed", "channel", "available", "pending", "history",
              "security", "phase", "key_present", "feature"):
    assert key in st
  assert st["key_present"] and st["installed"] == "0.17.0-1"

def test_a_policy_directory_is_digested_whole(tmp_path):
  """A changed or a new zone file is another policy; the same files are
  the same one."""
  d = tmp_path / "policy"
  (d / "zones").mkdir(parents=True)
  (d / "main.fw").write_text("zone wan = [eth0]\n")
  (d / "zones" / "wan.fw").write_text("@xdp(wan)\ndefault drop\n")
  first = fu.sha256_policy(str(d))
  assert first == fu.sha256_policy(str(d))
  (d / "zones" / "wan.fw").write_text("@xdp(wan)\ndefault allow\n")
  second = fu.sha256_policy(str(d))
  assert second != first
  (d / "zones" / "lan.fw").write_text("@xdp(lan)\ndefault drop\n")
  assert fu.sha256_policy(str(d)) != second

# -- One package before 0.17, a set of them after ---------------------------

def _names(paths):
  return sorted(os.path.basename(p) for p in paths)

def test_an_update_to_the_set_installs_every_package_of_it(box):
  """f-firewall 0.17.0-1 alone, to 0.17.1-1 as the metapackage and the
  packages it depends on: one apt run with each at that version."""
  fake, up, root = box
  fake.split.add("0.17.1-1")
  ask(up, "check")
  res = ask(up, "apply")
  assert res["outcome"] == "installed", res
  assert fake.installs[-1] == [f"{p}=0.17.1-1" for p in fu.PACKAGES]
  # The way back is the one package there was.
  keep = root / "var/lib/f/update/keep"
  assert _names(keep.glob("*.deb")) == ["f-firewall_0.17.0-1.deb"]
  # Every package is held, so `apt upgrade` leaves all of f alone.
  held = [c[2] for c in fake.calls if c[:2] == ["apt-mark", "hold"]]
  assert set(fu.PACKAGES) <= set(held)
  # Each one was downloaded and held to the index.
  got = up.read_state()["pending"]
  assert got["to"] == "0.17.1-1"

def test_going_back_from_the_set_installs_the_one_package(box):
  fake, up, root = box
  fake.split.add("0.17.1-1")
  ask(up, "check")
  ask(up, "apply")
  res = ask(up, "rollback")
  assert res["outcome"] == "rolled-back", res
  assert fake.installs[-1] == [str(root / "var/lib/f/update/keep/"
                                   "f-firewall_0.17.0-1.deb")]
  assert fake.installed == "0.17.0-1" and fake.others == set()

def test_a_confirmed_set_is_kept_whole(box):
  fake, up, root = box
  fake.split.add("0.17.1-1")
  ask(up, "check")
  ask(up, "apply")
  fake.calls.clear()
  ask(up, "confirm")
  keep = root / "var/lib/f/update/keep"
  assert _names(keep.glob("*.deb")) == sorted(
    f"{p}_0.17.1-1.deb" for p in fu.PACKAGES)
  # The update from one package was installed by the updater before
  # 0.17, which held f-firewall alone; the confirm holds them all.
  held = {c[2] for c in fake.calls if c[:2] == ["apt-mark", "hold"]}
  assert held == set(fu.PACKAGES)

def test_going_back_from_one_set_to_another_installs_all_of_it(box):
  fake, up, root = box
  fake.split |= {"0.17.0-1", "0.17.1-1"}
  fake.others = set(fu.PACKAGES[1:])
  ask(up, "check")
  ask(up, "apply")
  ask(up, "rollback")
  keep = root / "var/lib/f/update/keep"
  assert sorted(fake.installs[-1]) == sorted(
    str(keep / f"{p}_0.17.0-1.deb") for p in fu.PACKAGES)
  assert fake.installed == "0.17.0-1"
  assert fake.others == set(fu.PACKAGES[1:])

def test_a_way_back_an_older_updater_wrote_is_one_path(box):
  """The update to the set is applied by the updater of the version
  before it, which wrote `keep` as one path; this one rolls it back."""
  fake, up, root = box
  fake.split.add("0.17.1-1")
  ask(up, "check")
  ask(up, "apply")
  st = up.read_state()
  st["pending"]["keep"] = st["pending"]["keep"][0]
  up.write_state(st)
  assert ask(up, "rollback")["outcome"] == "rolled-back"
  assert fake.installs[-1] == [str(root / "var/lib/f/update/keep/"
                                   "f-firewall_0.17.0-1.deb")]

def test_the_package_list_is_the_one_cmake_packages():
  """f-update holds and keeps the packages cmake/package_names.cmake
  makes, the metapackage first."""
  text = (pathlib.Path(__file__).resolve().parents[2] / "cmake" /
          "package_names.cmake").read_text()
  names = dict(re.findall(r"^set\(F_PACKAGE_(\w+) ([\w-]+)\)", text, re.M))
  assert fu.META == names["META"]
  assert set(fu.PACKAGES) == set(names.values())

def test_a_restore_writes_only_what_differs(box):
  """fwd's watcher takes a policy file's new mtime for a change: a
  rollback that rewrote every file made fwd compile the policy again
  and move `current` under the check that compares it."""
  _, up, root = box
  policy = root / "etc/f/policy"
  policy.mkdir()
  (policy / "main.fw").write_text("import lan\n")
  (policy / "lan.fw").write_text("zone lan { default drop }\n")
  archive = up.backup("t1")
  for f in (policy / "main.fw", policy / "lan.fw"):
    os.utime(f, (1_000, 1_000))
  os.utime(policy, (1_000, 1_000))
  (root / "etc/f/rules.fw").write_text("changed\n")
  changed = up.restore(archive)
  assert changed == ["/etc/f/rules.fw"]
  assert (root / "etc/f/rules.fw").read_text() == \
    "zone lan { default drop }\n"
  assert [int(f.stat().st_mtime) for f in
          (policy / "main.fw", policy / "lan.fw", policy)] == [1_000] * 3

def test_going_back_restarts_fd_onto_the_old_name(box, monkeypatch):
  """Back to a version before 0.17, /usr/bin/fwd is gone and /usr/bin/fd
  is the program: the fd that runs the removed fwd is restarted."""
  fake, up, _ = box

  def file_inode(path):
    if path.endswith("/usr/bin/fwd"):
      return None
    return (1, hash("new"))
  monkeypatch.setattr(fake, "file_inode", file_inode)
  fake.exe["fd.service"] = "fwd, deleted"
  fake.exe["f-confd.service"] = fake.exe["einheit-f-ui.service"] = "new"
  assert up.restart_stale() == ["fd.service"]

def test_a_rollback_is_not_doomed_by_the_new_versions_failed_starts(box):
  fake, up, root = box
  fake.broken.add("0.17.1-1")
  fake.trips_guard = True
  ask(up, "check")
  res = ask(up, "apply")
  # The new fwd's two refused starts quarantined the bundle both
  # versions load; the old one, put back, would have refused it too.
  assert res["outcome"] == "rolled-back", res
  assert fake.installed == "0.17.0-1"
  assert not fake.fd_failed
  assert not (root / "var/lib/f/compiled/.load-attempt.json").exists()

def test_a_guard_record_from_before_the_update_is_left_alone(box):
  fake, up, root = box
  record = root / "var/lib/f/compiled/.load-attempt.json"
  record.write_text(json.dumps({"version": "v-1", "attempts": 2,
                                "first_s": int(fake.t) - 3600}))
  assert not up.clear_failed_attempts(int(fake.t))
  assert record.exists()
  # Nor one that cannot be read, or says nothing of when.
  record.write_text("{not json")
  assert not up.clear_failed_attempts(0)
  record.write_text(json.dumps({"version": "v-1", "attempts": 2}))
  assert not up.clear_failed_attempts(0)
  assert record.exists()
  record.write_text(json.dumps({"version": "v-1", "attempts": 1,
                                "first_s": int(fake.t)}))
  assert up.clear_failed_attempts(int(fake.t))
  assert not record.exists()
  assert not up.clear_failed_attempts(int(fake.t))
