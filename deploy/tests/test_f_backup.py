"""f-backup: the schedule, the retention and the store, on a fake box.

The fake box answers what f-backup asks (`f-sysconf save-config`,
`fctl status`, `f-sysconf features`, `systemctl`) from what the test
put in it, and the clock is the test's. Every test that a refusal or a
skip exists for would pass if it were missing only by accident.
"""

import json
import os
import stat

import pytest

import f_backup as fb

DOC = """# f appliance configuration backup.

format: 1
taken_at: 2026-12-08T03:00:00Z
source_hostname: gw1
source_version: 0.17.0
source_git_sha: abc
digest: {digest}

system_yaml: |
  hostname: gw1
"""

class FakeBox(fb.System):
  """What f-backup runs, answered from the test's state."""

  def __init__(self):
    self.t = 1765162800.0
    self.digest = "d1" * 32
    self.features = "backups on default\n"
    self.fd = {"autoreload_source": "", "log_level_persisted_to": "",
               "policy_unconfirmed": False}
    self.calls = []
    self.save_rc = 0
    self.slept = 0

  def run(self, argv, timeout=120):
    self.calls.append(list(argv))
    if argv[:2] == ["f-sysconf", "save-config"]:
      if self.save_rc:
        return self.save_rc, "", "/etc/f/system.yaml is empty"
      return 0, DOC.format(digest=self.digest), ""
    if argv[:2] == ["f-sysconf", "features"]:
      return 0, self.features, ""
    if argv[:2] == ["fctl", "status"]:
      return 0, json.dumps(self.fd) + "\n", ""
    if argv[0] == "systemctl" and argv[1] == "show":
      return 0, "@1765249200\n", ""
    if argv[0] == "systemctl":
      return 0, "", ""
    return 127, "", "not found"

  def now(self):
    return self.t

  def sleep(self, s):
    self.slept += s
    self.t += s

@pytest.fixture(name="box")
def fixture_box(tmp_path):
  sysm = FakeBox()
  b = fb.Backups(fb.Paths(str(tmp_path)), sysm, out=open(os.devnull, "w"))
  return b, sysm, tmp_path

# -- The schedule --------------------------------------------------------

def test_a_schedule_is_checked_and_normalised():
  cfg = fb.check_config({"schedule": "Weekly", "at": "07:30",
                         "day": "Friday", "keep_last": "5"})
  assert cfg["schedule"] == "weekly"
  assert cfg["day"] == "fri"
  assert cfg["keep_last"] == 5
  assert fb.on_calendar(cfg) == "Fri *-*-* 07:30:00"
  assert fb.on_calendar({**cfg, "schedule": "daily"}) == "*-*-* 07:30:00"
  assert fb.on_calendar({**cfg, "schedule": "change"}) == ""
  assert fb.on_calendar({**cfg, "schedule": "off"}) == ""

@pytest.mark.parametrize("bad,why", [
  ({"schedule": "hourly"}, "a schedule is one of"),
  ({"at": "24:00"}, "not a time of day"),
  ({"at": "3:00"}, "not a time of day"),
  ({"at": "03:00; rm -rf /"}, "not a time of day"),
  ({"day": "someday"}, "a day is one of"),
  ({"keep_last": -1}, "keep_last is 0 to"),
  ({"keep_days": 4000}, "keep_days is 0 to"),
  ({"keep_last": "x"}, "whole number"),
  ({"keep_last": 0, "keep_days": 0}, "fill the disk"),
  ({"colour": "red"}, "unknown key"),
])
def test_a_bad_schedule_is_refused(bad, why):
  with pytest.raises(fb.Refused, match=why):
    fb.check_config(bad)

def test_the_config_file_round_trips():
  cfg = fb.check_config({"schedule": "weekly", "at": "23:59", "day": "mon",
                         "keep_last": 3, "keep_days": 30})
  assert fb.check_config(fb.parse_config_text(fb.render_config(cfg))) == cfg

def test_the_drop_in_names_the_time():
  cfg = fb.check_config({"schedule": "daily", "at": "04:15"})
  text = fb.render_dropin(cfg)
  # The empty OnCalendar= clears the unit's default first.
  assert "OnCalendar=\nOnCalendar=*-*-* 04:15:00\n" in text

# -- The retention -------------------------------------------------------

def _b(ident, at):
  return {"id": ident, "at_s": at}

def test_keep_last_keeps_the_newest():
  bs = [_b(f"b{i}", 1000 + i) for i in range(5)]
  assert fb.expired(bs, 3, 0, 2000) == ["b0", "b1"]

def test_keep_days_removes_the_old():
  day = 86400
  bs = [_b("old", 0), _b("mid", 5 * day), _b("new", 9 * day)]
  assert fb.expired(bs, 0, 7, 10 * day) == ["old"]

def test_either_limit_removes():
  day = 86400
  bs = [_b("a", 0), _b("b", 9 * day), _b("c", 9 * day + 1),
        _b("d", 9 * day + 2)]
  assert fb.expired(bs, 2, 7, 10 * day) == ["a", "b"]

def test_the_newest_is_never_removed():
  # A box that was off for a month keeps what it had.
  assert fb.expired([_b("only", 0)], 0, 1, 90 * 86400) == []
  assert fb.expired([_b("a", 0), _b("b", 1)], 1, 1, 90 * 86400) == ["a"]

# -- The store -----------------------------------------------------------

def test_a_backup_is_root_s_alone(box):
  b, _, root = box
  got = b.take("manual", "alice")
  assert got["ok"] and got["trigger"] == "manual" and got["by"] == "alice"
  store = root / "var/lib/f/backups"
  assert stat.S_IMODE(store.stat().st_mode) == 0o700
  for name in os.listdir(store):
    assert stat.S_IMODE((store / name).stat().st_mode) == 0o600, name
  assert got["version"] == "0.17.0"
  assert got["digest"] == "d1" * 32
  assert got["hostname"] == "gw1"
  assert got["size"] == len(DOC.format(digest="d1" * 32))

def test_the_document_is_what_save_config_wrote(box):
  b, sysm, _ = box
  got = b.get(b.take()["id"], "alice")
  assert got["document"] == DOC.format(digest=sysm.digest)
  assert got["name"] == f"gw1-{got['id']}.f-backup"

def test_a_backup_names_fd_s_files(box):
  b, sysm, root = box
  policy = root / "rules.fw"
  policy.write_text("default drop\n")
  sysm.fd["autoreload_source"] = str(policy)
  sysm.fd["log_level_persisted_to"] = "/etc/f/fd.yaml"
  b.take()
  save = [c for c in sysm.calls if c[:2] == ["f-sysconf", "save-config"]][0]
  assert save == ["f-sysconf", "save-config", "--policy", str(policy),
                  "--fd-config", "/etc/f/fd.yaml"]

def test_a_changed_file_is_refused(box):
  b, _, root = box
  ident = b.take()["id"]
  path = root / "var/lib/f/backups" / f"{ident}.f-backup"
  path.write_text(path.read_text().replace("gw1", "gw2"))
  with pytest.raises(fb.Refused, match="SHA-256 differs"):
    b.get(ident)

@pytest.mark.parametrize("ident", [
  "../../etc/shadow", "20261208T030000Z-1a2b/../x", "", "x" * 21,
  "20261208T030000Z-1A2B"])
def test_only_an_id_names_a_file(box, ident):
  b, _, _ = box
  with pytest.raises(fb.Refused, match="not a backup id"):
    b.get(ident)
  with pytest.raises(fb.Refused, match="not a backup id"):
    b.delete(ident)

def test_delete_removes_both_files(box):
  b, _, root = box
  ident = b.take()["id"]
  b.delete(ident, "alice")
  assert not [n for n in os.listdir(root / "var/lib/f/backups")
              if n.startswith(ident)]
  with pytest.raises(fb.Refused, match="there is no backup"):
    b.delete(ident)

def test_take_applies_the_retention(box):
  b, sysm, _ = box
  b.write_config(fb.check_config({"keep_last": 2}))
  ids = []
  for i in range(4):
    sysm.t += 60
    sysm.digest = f"{i:02d}" * 32
    ids.append(b.take()["id"])
  assert [x["id"] for x in b.list()] == list(reversed(ids[2:]))

def test_a_configuration_that_cannot_be_read_is_said(box):
  b, sysm, _ = box
  sysm.save_rc = 1
  with pytest.raises(fb.Refused, match="could not be read"):
    b.take()
  assert b.list() == []

def test_status_says_schedule_next_and_backups(box):
  b, _, _ = box
  b.write_config(fb.check_config({"schedule": "daily", "at": "03:00"}))
  b.take("schedule")
  st = b.status()
  assert st["config"]["schedule"] == "daily"
  assert st["next_s"] == 1765249200
  assert len(st["backups"]) == 1 and st["total_bytes"] > 0
  assert "document" not in st["backups"][0]

def test_a_broken_config_file_is_said_not_guessed(box):
  b, _, root = box
  (root / "etc/f").mkdir(parents=True)
  (root / "etc/f/backup.yaml").write_text("schedule: hourly\n")
  st = b.status()
  assert "a schedule is one of" in st["config_error"]

# -- The schedule on the box ---------------------------------------------

def test_setting_a_schedule_writes_it_and_starts_the_writer(box):
  b, sysm, root = box
  got = b.set_config("alice", schedule="weekly", at="06:00", day="tue")
  assert got["ok"]
  assert got["message"] == "schedule weekly on tue at 06:00; keep the last 14"
  assert "schedule: weekly" in (root / "etc/f/backup.yaml").read_text()
  assert ["systemctl", "start", "f-backup-schedule.service"] in sysm.calls

def test_setting_keep_keeps_the_schedule(box):
  b, _, _ = box
  b.set_config(schedule="daily", at="01:00")
  b.set_config(keep_last="5", keep_days="30")
  cfg = b.config()
  assert (cfg["schedule"], cfg["at"], cfg["keep_last"],
          cfg["keep_days"]) == ("daily", "01:00", 5, 30)

def test_a_feature_that_is_off_refuses_a_schedule(box):
  b, sysm, root = box
  sysm.features = "backups off features.yaml\n"
  with pytest.raises(fb.Refused, match="turned off"):
    b.set_config(schedule="daily")
  assert not (root / "etc/f/backup.yaml").exists()

def test_reschedule_writes_the_timer_and_the_path(box):
  b, sysm, root = box
  b.write_config(fb.check_config({"schedule": "daily", "at": "02:30"}))
  assert b.reschedule()["on_calendar"] == "*-*-* 02:30:00"
  dropin = root / "etc/systemd/system/f-backup.timer.d/schedule.conf"
  assert "OnCalendar=*-*-* 02:30:00" in dropin.read_text()
  assert ["systemctl", "enable", "f-backup.timer"] in sysm.calls
  assert ["systemctl", "disable", "--now", "f-backup-change.path"] in \
    sysm.calls
  sysm.calls.clear()
  b.write_config(fb.check_config({"schedule": "change"}))
  got = b.reschedule()
  assert got == {"ok": True, "on_calendar": "", "after_change": True}
  assert not dropin.exists()
  assert ["systemctl", "disable", "--now", "f-backup.timer"] in sysm.calls
  assert ["systemctl", "enable", "--now", "f-backup-change.path"] in \
    sysm.calls

# -- What the units run --------------------------------------------------

def test_a_change_backup_is_only_taken_in_change_mode(box):
  b, _, _ = box
  b.write_config(fb.check_config({"schedule": "daily"}))
  assert "not `change`" in b.run("change")["skipped"]
  assert b.list() == []

def test_a_change_backup_skips_what_the_newest_holds(box):
  b, sysm, _ = box
  b.write_config(fb.check_config({"schedule": "change"}))
  first = b.run("change")
  assert first["trigger"] == "change"
  again = b.run("change")
  assert "newest backup holds" in again["skipped"]
  sysm.digest = "e2" * 32
  assert b.run("change")["trigger"] == "change"
  assert len(b.list()) == 2

def test_a_change_backup_waits_for_the_window(box):
  b, sysm, _ = box
  b.write_config(fb.check_config({"schedule": "change"}))
  sysm.fd["policy_unconfirmed"] = True
  polls = {"n": 0}
  real_sleep = sysm.sleep

  def sleep(s):
    real_sleep(s)
    polls["n"] += 1
    if polls["n"] == 4:
      # Confirmed: what is on disk now is what is kept.
      sysm.fd["policy_unconfirmed"] = False
      sysm.digest = "c3" * 32
  sysm.sleep = sleep
  got = b.run("change")
  assert got["digest"] == "c3" * 32
  assert sysm.slept == fb.SETTLE_S + 3 * fb.WINDOW_POLL_S

def test_a_network_window_holds_a_change_backup(box):
  b, sysm, root = box
  b.write_config(fb.check_config({"schedule": "change"}))
  state = root / "var/lib/f/confd/confd.state"
  state.parent.mkdir(parents=True)
  state.write_text("PENDING 1 x 1765162900000 7\n")
  waits = []

  def sleep(s):
    waits.append(s)
    if len(waits) == 3:
      state.write_text("PENDING 0 x 0 7\n")
  sysm.sleep = sleep
  assert b.run("change")["trigger"] == "change"
  # The settle, then two looks while the window was open.
  assert waits == [fb.SETTLE_S, fb.WINDOW_POLL_S, fb.WINDOW_POLL_S]

def test_a_scheduled_backup_is_only_taken_on_a_time_schedule(box):
  b, _, _ = box
  b.write_config(fb.check_config({"schedule": "change"}))
  assert "no time schedule" in b.run("schedule")["skipped"]
  b.write_config(fb.check_config({"schedule": "weekly"}))
  assert b.run("schedule")["trigger"] == "schedule"

def test_a_scheduled_backup_refuses_when_the_feature_is_off(box):
  b, sysm, _ = box
  b.write_config(fb.check_config({"schedule": "daily"}))
  sysm.features = "backups off features.yaml\n"
  with pytest.raises(fb.Refused, match="turned off"):
    b.run("schedule")

# -- The command line ----------------------------------------------------

def test_main_answers_json_and_its_exit_says_ok(tmp_path, capsys,
                                                monkeypatch):
  monkeypatch.setattr(fb, "System", FakeBox)
  assert fb.main(["--json", "--root", str(tmp_path), "--by", "bob",
                  "take"]) == 0
  got = json.loads(capsys.readouterr().out)
  assert got["by"] == "bob" and got["trigger"] == "manual"
  assert fb.main(["--json", "--root", str(tmp_path), "get",
                  "../x"]) == 1
  assert "not a backup id" in json.loads(capsys.readouterr().out)["error"]
  assert fb.main(["--root", str(tmp_path), "get", got["id"]]) == 0
  assert capsys.readouterr().out.startswith("# f appliance")

# -- The document, from the real f-sysconf ------------------------------

def _f_sysconf():
  """The built f-sysconf, or None."""
  here = os.path.dirname(os.path.abspath(__file__))
  repo = os.path.dirname(os.path.dirname(here))
  for d in (os.environ.get("F_BUILD_DIR", ""), os.path.join(repo, "build")):
    path = os.path.join(d, "f-sysconf") if d else ""
    if path and os.access(path, os.X_OK):
      return path
  return None

def test_save_config_renders_what_f_backup_reads(tmp_path):
  binary = _f_sysconf()
  if not binary:
    pytest.skip("f-sysconf is not built; set F_BUILD_DIR")
  system = tmp_path / "system.yaml"
  system.write_text("hostname: gw-test\n")
  policy = tmp_path / "rules.fw"
  policy.write_text("default drop\n")
  r = fb.System().run([binary, "-c", str(system), "save-config",
                       "--policy", str(policy), "--fd-config", ""])
  assert r[0] == 0, r[2]
  facts = fb.document_facts(r[1])
  assert facts["format"] == "1"
  assert facts["source_hostname"] == "gw-test"
  assert len(facts["digest"]) == 64
  assert "  default drop\n" in r[1]
  # A system configuration that cannot be read is no backup.
  r = fb.System().run([binary, "-c", str(tmp_path / "none.yaml"),
                       "save-config"])
  assert r[0] == 1 and "nothing to back up" in r[2]

def test_save_config_carries_a_policy_directory_by_name(tmp_path):
  binary = _f_sysconf()
  if not binary:
    pytest.skip("f-sysconf is not built; set F_BUILD_DIR")
  system = tmp_path / "system.yaml"
  system.write_text("hostname: gw-test\n")
  pol = tmp_path / "policy"
  (pol / "zones").mkdir(parents=True)
  (pol / "main.fw").write_text("zone lan { interfaces = [lan0] }\n")
  (pol / "zones" / "lan.fw").write_text("@xdp(lan)\nallow if true\n")
  r = fb.System().run([binary, "-c", str(system), "save-config",
                       "--policy", str(pol), "--fd-config", ""])
  assert r[0] == 0, r[2]
  assert "policy_files:" in r[1]
  assert "zones/lan.fw" in r[1] and "main.fw" in r[1]
  # The assembled text is there too, for a reader without directories.
  assert "rules_fw: |" in r[1]
