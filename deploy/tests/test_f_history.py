"""f-history: the configuration's history in git, on a fake box with a
real git.

The fake box answers `fctl status`, `f-sysconf features` and `systemctl`
from the test's state; git and ssh-keygen are the real ones. A commit is
read back with git, so what is checked is the repository, not what the
tool says it did.
"""

import json
import os
import shutil
import subprocess

import pytest

import f_history as fh

pytestmark = pytest.mark.skipif(shutil.which("git") is None,
                                reason="git is not installed")

class FakeBox(fh.System):
  """fd, the feature switches and systemd, as the test sets them."""

  def __init__(self):
    self.t = 1796700000.0
    self.fd = {"fd_version": "0.17.0", "policy_unconfirmed": False,
               "autoreload_source": "/etc/f/rules.fw",
               "log_level_persisted_to": "/etc/f/fd.yaml"}
    self.features = "history on default\n"
    self.calls = []
    # What fd says on each look while a record waits: a list of dicts
    # applied in turn.
    self.script = []

  def run(self, argv, timeout=120, env=None, stdin=None):
    self.calls.append(list(argv))
    if argv[:2] == ["fctl", "status"]:
      if self.script:
        self.fd.update(self.script.pop(0))
      return 0, json.dumps(self.fd) + "\n", ""
    if argv[:2] == ["f-sysconf", "features"]:
      return 0, self.features, ""
    if argv[0] == "systemctl":
      return 0, "", ""
    env = {**(env or {}), "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_NOSYSTEM": "1"}
    return super().run(argv, timeout, env, stdin)

  def now(self):
    return self.t

  def sleep(self, s):
    self.t += s

  def hostname(self):
    return "gw1"

def _write(root, path, text):
  full = os.path.join(root, path.lstrip("/"))
  os.makedirs(os.path.dirname(full), exist_ok=True)
  with open(full, "w", encoding="utf-8") as f:
    f.write(text)

@pytest.fixture(name="box")
def fixture_box(tmp_path):
  root = str(tmp_path)
  for path, text in {
      "/etc/f/system.yaml": "hostname: gw1\n",
      "/etc/f/rules.fw": "default drop\n",
      "/etc/f/fd.yaml": "log_level: info\n",
      "/etc/f/features.yaml": "profile: appliance\n",
      "/etc/f/tests/ssh.pkt": "case ssh\n",
      "/etc/f/ui-users": "admin:admin:$argon2id$secret\n",
      "/etc/f/tls/console.key": "-----BEGIN PRIVATE KEY-----\n",
      "/etc/f/tables/bans": "192.0.2.1\n",
      "/etc/f/generated/dnsmasq.conf": "x\n",
      "/etc/f/notes.fw.orig": "not a policy\n"}.items():
    _write(root, path, text)
  sysm = FakeBox()
  return fh.History(root, sysm, out=open(os.devnull, "w")), sysm, root

def git(h, *args):
  return subprocess.run(["git", f"--git-dir={h.repo}", *args],
                        capture_output=True, text=True, check=True,
                        env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null"}
                        ).stdout

# -- What is in the repository -------------------------------------------

def test_the_first_record_imports_the_configuration(box):
  h, _, _ = box
  got = h.record()
  assert got["import"]
  files = git(h, "ls-tree", "-r", "--name-only", "HEAD").split()
  assert files == ["fd.yaml", "features.yaml", "policy/rules.fw",
                   "policy/tests/ssh.pkt", "system.yaml"]
  assert git(h, "log", "-1", "--format=%an <%ae>").strip() == \
    "the box <f@gw1>"
  assert "Change-Kind: import" in git(h, "log", "-1", "--format=%B")

def test_secrets_and_runtime_tables_are_never_committed(box):
  h, _, _ = box
  h.record()
  every = git(h, "log", "--all", "--name-only", "--format=")
  for gone in ("ui-users", "console.key", "bans", "dnsmasq", "orig"):
    assert gone not in every

def test_the_repository_is_root_s_alone(box):
  h, _, root = box
  h.record()
  for d in (h.repo, h.state()):
    assert oct(os.stat(d).st_mode & 0o777) == "0o700", d

def test_a_policy_directory_keeps_its_paths(box):
  h, sysm, root = box
  _write(root, "/etc/f/policy/main.fw", "default drop\n")
  _write(root, "/etc/f/policy/zones/lan.fw", "zone lan\n")
  _write(root, "/etc/f/tests/lan.pkt", "case\n")
  _write(root, "/etc/f/policy/README", "not policy\n")
  sysm.fd["autoreload_source"] = "/etc/f/policy"
  h.record()
  files = git(h, "ls-tree", "-r", "--name-only", "HEAD").split()
  assert "policy/main.fw" in files and "policy/zones/lan.fw" in files
  assert "policy/tests/lan.pkt" in files
  assert "policy/README" not in files and "policy/rules.fw" not in files
  got = h.get(git(h, "rev-parse", "HEAD").strip())
  assert got["rules_fw"] == ""
  assert {f["name"]: f["text"] for f in got["policy_files"]} == {
    "main.fw": "default drop\n", "zones/lan.fw": "zone lan\n"}

# -- One commit per confirmed change -------------------------------------

def test_a_confirmed_policy_change_is_its_author_s(box):
  h, sysm, root = box
  h.record()
  _write(root, "/etc/f/rules.fw", "default drop\nallow tcp 22\n")
  pending = {"policy_unconfirmed": True, "policy_pending_by": "alice",
             "policy_pending_from": "console 10.9.0.2",
             "policy_pending_summary": "1 rule added",
             "policy_pending_id": "c-17", "policy_window_s": 300,
             "policy_pending_comment": "ssh for the backup host"}
  sysm.script = [pending, pending, {
    "policy_unconfirmed": False,
    "policy_last_change": {"state": "confirmed", "id": "c-17",
                           "who": "alice", "ended_s": sysm.t + 30}}]
  got = h.record()
  assert got["commit"]
  assert git(h, "log", "-1", "--format=%an <%ae>").strip() == \
    "alice <alice@gw1>"
  body = git(h, "log", "-1", "--format=%B")
  assert body.startswith("ssh for the backup host\n")
  assert "1 rule added" in body
  assert "Change-Id: c-17" in body
  assert "Confirm-Window: confirmed (5 min)" in body
  assert "Box-Version: 0.17.0" in body
  assert "Change-Kind: policy" in body
  assert git(h, "rev-list", "--count", "HEAD").strip() == "2"

def test_a_window_closed_before_it_looked_is_fd_s_last_change(box):
  h, sysm, root = box
  h.record()
  _write(root, "/etc/f/rules.fw", "default drop\nallow tcp 25\n")
  last = {"state": "confirmed", "id": "c-19", "who": "erin",
          "summary": "1 rule added", "comment": "mail", "ended_s": 1}
  sysm.fd["policy_last_change"] = last
  h.record()
  assert git(h, "log", "-1", "--format=%an %s").strip() == "erin mail"
  # The same record of fd's is not anyone's second change.
  _write(root, "/etc/f/rules.fw", "default drop\n")
  h.record()
  assert git(h, "log", "-1", "--format=%an").strip() == "the box"

def test_a_split_and_a_join_are_one_commit_each(box):
  h, sysm, root = box
  h.record()
  # Split: the policy is a directory now, and fd watches it.
  _write(root, "/etc/f/policy/main.fw", "zone lan\n")
  _write(root, "/etc/f/policy/zones/lan.fw", "@xdp(lan)\n")
  os.unlink(os.path.join(root, "etc/f/rules.fw"))
  sysm.fd["autoreload_source"] = "/etc/f/policy"
  h.record()
  st = git(h, "show", "--name-status", "--no-renames", "--format=",
           "HEAD").split("\n")
  assert sorted(line for line in st if line) == [
    "A\tpolicy/main.fw", "A\tpolicy/zones/lan.fw", "D\tpolicy/rules.fw"]
  # The tests are beside the policy either way: they did not move.
  assert "policy/tests/ssh.pkt" not in "".join(st)
  # Join: one file again.
  _write(root, "/etc/f/rules.fw", "zone lan\n@xdp(lan)\n")
  sysm.fd["autoreload_source"] = "/etc/f/rules.fw"
  h.record()
  st = git(h, "show", "--name-status", "--no-renames", "--format=",
           "HEAD").split("\n")
  assert sorted(line for line in st if line) == [
    "A\tpolicy/rules.fw", "D\tpolicy/main.fw", "D\tpolicy/zones/lan.fw"]
  assert git(h, "rev-list", "--count", "HEAD").strip() == "3"

def test_a_rolled_back_change_commits_nothing(box):
  h, sysm, root = box
  h.record()
  before = git(h, "rev-parse", "HEAD")
  # The window opened and ran out; fd put the file back.
  sysm.script = [{"policy_unconfirmed": True, "policy_pending_by": "bob",
                  "policy_pending_id": "c-18"},
                 {"policy_unconfirmed": False,
                  "policy_last_change": {"state": "expired",
                                         "id": "c-18"}}]
  got = h.record()
  assert "nothing that is kept changed" in got["skipped"]
  assert git(h, "rev-parse", "HEAD") == before

def test_a_system_commit_is_f_confd_s_author_with_the_noted_comment(box):
  h, sysm, root = box
  h.record()
  sysm.t += 100
  _write(root, "/etc/f/system.yaml", "hostname: gw2\n")
  stamp = fh.datetime.datetime.fromtimestamp(
    sysm.t, fh.datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
  _write(root, "/var/lib/f/confd/confd.state",
         "NEXT_REV 3\nPENDING 0 0 0 0\n"
         "COMMIT 1 1 carol 2026-12-01T10:00:00.000Z\n"
         f"COMMIT 2 2 dave {stamp}\n")
  _write(root, "/var/lib/f/history/notes.jsonl",
         json.dumps({"at_s": sysm.t - 1, "kind": "system", "who": "dave",
                     "comment": "rename the box"}) + "\n")
  h.record()
  assert git(h, "log", "-1", "--format=%an <%ae>").strip() == \
    "dave <dave@gw1>"
  body = git(h, "log", "-1", "--format=%B")
  assert body.startswith("rename the box\n")
  assert "Change-Id: 2" in body and "Change-Kind: system" in body

def test_a_change_nobody_is_known_for_is_the_box_s(box):
  h, _, root = box
  h.record()
  _write(root, "/etc/f/fd.yaml", "log_level: debug\n")
  h.record()
  assert git(h, "log", "-1", "--format=%an <%ae>").strip() == \
    "the box <f@gw1>"
  assert "Change-Kind: settings" in git(h, "log", "-1", "--format=%B")

@pytest.mark.parametrize("user,want", [
  ("alice", ("alice", "alice@gw1")),
  ("root", ("root", "root@gw1")),
  ("", (fh.BOX_AUTHOR, "f@gw1")),
  ("f-confd", (fh.BOX_AUTHOR, "f@gw1")),
  ("x y <evil@example.com>", (fh.BOX_AUTHOR, "f@gw1")),
])
def test_an_author_is_a_user_at_this_box_and_nothing_else(user, want):
  assert fh.author_of(user, "gw1") == want

def test_the_feature_off_records_nothing(box):
  h, sysm, _ = box
  sysm.features = "history off features.yaml\n"
  assert "turned off" in h.record()["skipped"]
  assert not os.path.exists(h.repo)

# -- Reading it back -----------------------------------------------------

def test_log_show_and_get(box):
  h, _, root = box
  h.record()
  _write(root, "/etc/f/rules.fw", "default allow\n")
  h.record()
  log = h.log_entries()["commits"]
  assert len(log) == 2 and log[0]["files"] == ["policy/rules.fw"]
  assert log[0]["trailers"]["Change-Kind"] == "policy"
  shown = h.show(log[0]["short"])
  assert "-default drop" in shown["diff"] and "+default allow" in shown["diff"]
  assert shown["changes"] == [{"path": "policy/rules.fw", "status": "M",
                               "before": "default drop\n",
                               "after": "default allow\n"}]
  first = h.show(log[1]["sha"])
  assert first["parent"] == "" and all(c["status"] == "A"
                                       for c in first["changes"])
  old = h.get(log[1]["sha"])
  assert old["rules_fw"] == "default drop\n"
  assert old["system_yaml"] == "hostname: gw1\n"
  for bad in ("HEAD~1", "--all", "../x", "zzzzzzz"):
    with pytest.raises(fh.Refused):
      h.show(bad)

# -- The remote ----------------------------------------------------------

@pytest.mark.parametrize("url", [
  "git@github.com:acme/fw-config.git", "ssh://git@gitea.lan:2222/fw/c.git",
  "gitlab.lan:ops/f.git", "ssh://10.0.2.2:2201/srv/git/config.git"])
def test_an_ssh_remote_is_taken(url):
  assert fh.check_url(url) == url

@pytest.mark.parametrize("url,why", [
  ("https://github.com/acme/c.git", "HTTPS remote is not supported"),
  ("-oProxyCommand=sh x:y", "not an SSH git address"),
  ("git@host:path; rm -rf /", "not an SSH git address"),
  ("/srv/git/c.git", "not an SSH git address"),
  ("", "not an SSH git address")])
def test_anything_else_is_refused(url, why):
  with pytest.raises(fh.Refused, match=why):
    fh.check_url(url)

@pytest.mark.parametrize("branch", ["../x", "a..b", "-f", "x.lock", "",
                                    "a b"])
def test_a_branch_is_a_branch(branch):
  with pytest.raises(fh.Refused):
    fh.check_branch(branch)

def test_a_remote_makes_the_deploy_key_and_names_the_branch(box):
  h, sysm, root = box
  got = h.set_remote("git@git.lan:fw/config.git")
  assert got["branch"] == "gw1"
  assert got["public_key"].startswith("ssh-ed25519 ")
  assert got["public_key"].endswith("f-history@gw1")
  assert oct(os.stat(h.state("id_ed25519")).st_mode & 0o777) == "0o600"
  assert ["systemctl", "enable", "--now", "f-history-push.timer"] in \
    sysm.calls
  st = h.status()
  assert st["remote"] == "git@git.lan:fw/config.git"
  assert st["public_key"] == got["public_key"]
  h.set_remote(clear=True)
  assert h.status()["remote"] == ""

def _local_remote(h, root, path):
  """A remote git can reach without a network: a bare repository on
  disk, written into history.yaml past the SSH check, which is what
  is tested here: the push and its backoff."""
  subprocess.run(["git", "init", "-q", "--bare", path], check=True)
  _write(root, "/etc/f/history.yaml", f"remote: {path}\nbranch: gw1\n")

def test_a_push_lands_on_the_box_s_branch(box, tmp_path):
  h, _, root = box
  remote = str(tmp_path / "remote.git")
  _local_remote(h, root, remote)
  got = h.record()
  assert got["push"]["ok"], got
  head = git(h, "rev-parse", "HEAD").strip()
  assert subprocess.run(["git", f"--git-dir={remote}", "rev-parse", "gw1"],
                        capture_output=True, text=True).stdout.strip() == head
  st = h.status()
  assert st["push"]["pushed"] == head and not st["behind"]

def test_a_failed_push_backs_off_and_is_tried_again(box, tmp_path):
  h, sysm, root = box
  remote = str(tmp_path / "later.git")
  _write(root, "/etc/f/history.yaml", f"remote: {remote}\nbranch: gw1\n")
  got = h.record()
  assert not got["push"]["ok"]
  st = h.status()["push"]
  assert st["attempts"] == 1 and st["next_s"] == int(sysm.t) + 60
  assert h.status()["behind"]
  # Not due yet: nothing is tried.
  assert h.push(if_due=True)["skipped"] == "nothing due"
  sysm.t += 61
  assert not h.push(if_due=True)["ok"]
  assert h.status()["push"]["next_s"] == int(sysm.t) + 120
  # The remote is there now: the next due push lands.
  subprocess.run(["git", "init", "-q", "--bare", remote], check=True)
  sysm.t += 121
  assert h.push(if_due=True)["ok"]
  st = h.status()["push"]
  assert st["attempts"] == 0 and st["error"] == ""
  assert h.push(if_due=True)["skipped"] == "nothing due"

def test_backoff_doubles_to_an_hour():
  assert [fh.backoff(n) for n in (1, 2, 3, 7, 30)] == \
    [60, 120, 240, 3600, 3600]

def test_main_answers_json(box, capsys, monkeypatch):
  _, _, root = box
  monkeypatch.setattr(fh, "System", FakeBox)
  assert fh.main(["--json", "--root", root, "record"]) == 0
  assert json.loads(capsys.readouterr().out)["import"]
  assert fh.main(["--json", "--root", root, "show", "nope"]) == 1
  assert "not a commit" in json.loads(capsys.readouterr().out)["error"]
