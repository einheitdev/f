"""f-metrics on an appliance: the catalogue, each family from what its
source answers, the lease diff, DNS and NTP parsing, basic auth and TLS,
and the whole scrape against fakes."""

import base64
import http.client
import json
import pathlib
import socket
import ssl
import struct
import subprocess

import pytest

from f_agent import appliance
from f_agent import confdctl
from f_agent import expo
from f_agent import fdctl
from f_agent import metrics

from test_metrics import parse, value  # noqa: I100 - the suite's helper

DOCS = pathlib.Path(__file__).resolve().parents[2] / "docs"

# -- the catalogue -----------------------------------------------------------

def test_shared_names_mean_what_they_mean_on_a_node():
  for name in appliance.SHARED:
    assert appliance.APPLIANCE_CATALOGUE[name] == metrics.CATALOGUE[name]

def test_own_names_do_not_collide_with_the_agents():
  clash = set(appliance.OWN) & set(metrics.CATALOGUE)
  # The standard process_* names are each exporter's own process.
  assert clash <= {n for n in metrics.CATALOGUE if n.startswith("process_")}

def test_every_appliance_metric_is_documented():
  doc = (DOCS / "observability.md").read_text(encoding="utf-8")
  section = doc[doc.index("## On an appliance"):]
  missing = [n for n in appliance.APPLIANCE_CATALOGUE
             if f"`{n}`" not in section]
  assert not missing, f"observability.md § On an appliance lacks {missing}"

def test_counters_end_in_total():
  for name, (kind, _h) in appliance.OWN.items():
    assert (kind == expo.COUNTER) == name.endswith("_total"), name

# -- fd ----------------------------------------------------------------------

class FakeFd:
  """fd's answers by opcode name; a name mapped to an exception raises."""

  def __init__(self, answers):
    self.answers = answers
    self.asked = []

  def call(self, op, body=None, timeout=15.0, allow_list=False):
    self.asked.append((op, body))
    got = self.answers.get(op, {"error": "no"})
    if isinstance(got, Exception):
      raise got
    return got

STATUS = {
  "fd_version": "0.17.0", "fd_git_sha": "abc", "uptime_s": 10,
  "l7": {"state": "idle", "up": False},
  "policy_unconfirmed": True, "policy_revert_in_s": 42,
  "conntrack": {"entries": 3, "entries6": 1, "capacity": 65536,
                "capacity6": 16384, "pressure_scale": 750,
                "total_evicted": 9,
                "by_kind": {"tcp_established": 2, "udp": 2}},
  "nat": {"enabled": True, "entries": 1, "max_entries": 1024},
  "reloads": {"ok": 2, "failed": 1},
}
ZONES = [
  {"zone": "lan", "interfaces": ["lan0"],
   "stats": {"enabled": True, "allowed": {"packets": 10, "bytes": 1000},
             "dropped": {"packets": 2, "bytes": 120}}},
  {"zone": "wan", "interfaces": ["wan0"], "stats": {"enabled": False}},
]

def fake_fd():
  return FakeFd({"status": STATUS, "zones": ZONES,
                 "endpoint_list": {"zones": [], "endpoints": []},
                 "table_list": {"tables": [{"name": "bans", "count": 3,
                                            "max": 100}]},
                 "fwl_counters": {"zones": []},
                 "drops": {"enabled": True,
                           "stats": {"recorded": 5, "suppressed": 1,
                                     "lost": 0}}})

L7 = {
  "state": "up", "up": True, "heartbeat_age_ms": 40,
  "decided": {"allowed": 7, "denied": 2},
  "pending": {"now": 1, "per_source_cap": 64, "global_cap": 8192},
  "guarded": 3,
  "resets": {"rule": 2, "per_source_cap": 0, "global_cap": 0,
             "no_rules": 0, "sent": 4},
  "allowed_names": {"recorded": 5, "suppressed": 2, "per_s": 100},
  "table_updates": {"taken": 4, "refused": 0},
  "terminated": {"accepted": 6, "proxied": 3, "onward": 2, "denied": 1,
                 "at_deadline": 0, "capped": 0, "unverified": 0,
                 "connect_failed": 0, "proxy_refused": 1,
                 "time_wait_destroyed": 0,
                 "closed": 5, "reset": 1, "open": 2},
  "counters": {"allowed": 7, "denied": 2, "pending": 1, "retained": 3,
               "term_proxied": 3, "term_open": 2},
  "datapath": {"syn": 9, "tc_rst_server": 1, "tc_strip": 2},
}

def test_l7_families():
  p = parse(expo.render(appliance.l7_samples(L7),
                        appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_l7_state", state="up") == 1
  assert value(p, "f_l7_up") == 1
  assert value(p, "f_l7_heartbeat_age_seconds") == 0.04
  assert value(p, "f_l7_decisions_total", verdict="denied") == 2
  assert value(p, "f_l7_pending_flows") == 1
  assert value(p, "f_l7_pending_cap", cap="global") == 8192
  assert value(p, "f_l7_guarded_flows") == 3
  assert value(p, "f_l7_resets_total", reason="rule") == 2
  assert value(p, "f_l7_allowed_names_total", result="suppressed") == 2
  assert value(p, "f_l7_table_updates_total", result="taken") == 4
  # `proxy to`: what became of terminated connections, and those open.
  assert value(p, "f_l7_terminated_total", result="proxied") == 3
  assert value(p, "f_l7_terminated_total", result="onward") == 2
  assert value(p, "f_l7_terminated_total", result="proxy_refused") == 1
  assert value(p, "f_l7_terminated_open") == 2
  assert value(p, "f_l7_counter_total", counter="term_proxied") == 3
  assert value(p, "f_l7_counter_total", counter="term_open") is None
  assert value(p, "f_l7_counter_total", counter="allowed") == 7
  # Levels are the gauges', not counters.
  assert value(p, "f_l7_counter_total", counter="pending") is None
  # The tc companion's counts beside the park's.
  assert value(p, "f_l7_datapath_total", counter="tc_rst_server") == 1
  assert value(p, "f_l7_datapath_total", counter="tc_strip") == 2

def test_l7_off_or_before_a_report():
  p = parse(expo.render(appliance.l7_samples(
      {"state": "off", "up": False, "heartbeat_age_ms": None,
       "decided": None, "pending": None, "counters": {}, "datapath": {}}),
      appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_l7_state", state="off") == 1
  assert value(p, "f_l7_up") == 0
  assert value(p, "f_l7_heartbeat_age_seconds") is None
  assert value(p, "f_l7_decisions_total", verdict="allowed") is None
  # An fd too old to say anything of f-l7.
  assert not appliance.l7_samples(None)
  assert not appliance.l7_samples({"state": "?"})

def test_fd_families_and_zones():
  errors = appliance.Errors()
  out, zones = appliance.fd_samples(fake_fd(), errors)
  p = parse(expo.render(out, appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_fd_up") == 1
  assert zones == {"lan": ["lan0"], "wan": ["wan0"]}
  assert value(p, "f_zone_packets_total", zone="lan", verdict="dropped") == 2
  assert value(p, "f_zone_bytes_total", zone="lan", verdict="allowed") == 1000
  # Not counting is not zero: the zone says so and has no verdicts.
  assert value(p, "f_zone_counting", zone="wan") == 0
  assert value(p, "f_zone_packets_total", zone="wan",
               verdict="dropped") is None
  assert value(p, "f_conntrack_kind_entries", kind="udp") == 2
  assert value(p, "f_conntrack_pressure_ratio") == 0.75
  assert value(p, "f_conntrack_capacity", family="ipv6") == 16384
  assert value(p, "f_confirm_window_open", plane="policy") == 1
  assert value(p, "f_confirm_window_remaining_seconds", plane="policy") == 42
  assert value(p, "f_table_entries", table="bans") == 3
  assert value(p, "f_drop_events_total", result="recorded") == 5
  assert value(p, "f_l7_state", state="idle") == 1
  assert value(p, "f_build_info", component="fd", version="0.17.0",
               git_sha="abc") == 1

def test_fd_down_is_one_sample_and_counted():
  errors = appliance.Errors()
  out, zones = appliance.fd_samples(
    FakeFd({"status": fdctl.FdUnreachable("no")}), errors)
  assert [s.name for s in out] == ["f_fd_up"] and out[0].value == 0
  assert zones == {}
  p = parse(expo.render(errors.samples(), appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_metrics_scrape_errors_total", what="fd") == 1

def test_conntrack_before_the_first_sweep_has_no_kinds():
  out = appliance.conntrack_samples({"capacity": 1, "by_kind": None})
  assert "f_conntrack_kind_entries" not in [s.name for s in out]

def test_drop_events_off_say_nothing():
  assert appliance.drop_tally_samples({"enabled": False}) == []

# -- ports -------------------------------------------------------------------

def sysfs(tmp_path, name, state="up", speed="1000", **stats):
  base = tmp_path / name
  (base / "statistics").mkdir(parents=True)
  (base / "operstate").write_text(state + "\n")
  (base / "speed").write_text(speed + "\n")
  for d in ("rx", "tx"):
    for s in ("bytes", "packets", "errors", "dropped"):
      (base / "statistics" / f"{d}_{s}").write_text(
        str(stats.get(f"{d}_{s}", 0)) + "\n")

def test_interfaces_read_sysfs(tmp_path):
  sysfs(tmp_path, "lan0", rx_bytes=1234, tx_dropped=7)
  sysfs(tmp_path, "wan0", state="down", speed="-1")
  out, failed = appliance.interface_samples(
    {"lan": ["lan0"], "wan": ["wan0", "gone0"]}, str(tmp_path))
  assert not failed
  p = parse(expo.render(out, appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_interface_up", interface="lan0", zone="lan") == 1
  assert value(p, "f_interface_up", interface="wan0", zone="wan") == 0
  assert value(p, "f_interface_speed_bytes", interface="lan0",
               zone="lan") == 125_000_000
  # A driver without a speed has none, not -1.
  assert value(p, "f_interface_speed_bytes", interface="wan0",
               zone="wan") is None
  assert value(p, "f_interface_bytes_total", interface="lan0", zone="lan",
               direction="rx") == 1234
  assert value(p, "f_interface_drops_total", interface="lan0", zone="lan",
               direction="tx") == 7
  # A port that is not there is absent.
  assert all(s.labels.get("interface") != "gone0" for s in out)

# -- f-confd -----------------------------------------------------------------

OBSERVED = {
  "commits": 7,
  "confirm": {"open": True, "pending": 8, "rollback_to": 7,
              "deadline_s": 1100},
  "dhcp": [{"zone": "lan", "pool_size": 10,
            "ranges": [["192.168.0.10", "192.168.0.19"]]}],
  "update": {"installed": "0.17.0-1", "available": {"version": "0.18.0"},
             "last_check": {"at_s": 900, "ok": True}, "phase": "idle"},
}

def test_confd_families():
  p = parse(expo.render(appliance.confd_samples(OBSERVED, 1000),
                        appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_confd_up") == 1
  assert value(p, "f_system_commits") == 7
  assert value(p, "f_confirm_window_open", plane="system") == 1
  assert value(p, "f_confirm_window_remaining_seconds", plane="system") == 100
  assert value(p, "f_dhcp_pool_addresses", zone="lan") == 10
  assert value(p, "f_update_available") == 1
  assert value(p, "f_update_last_check_ok") == 1
  assert value(p, "f_update_phase", phase="idle") == 1
  assert value(p, "f_build_info", component="package", version="0.17.0-1",
               git_sha="") == 1

def test_disk_families():
  observed = dict(OBSERVED)
  observed["disk"] = {"tight": True, "categories": [
    {"name": "journal", "bytes": 190, "limit": 200},
    {"name": "leases", "bytes": 5, "limit": 0}]}
  p = parse(expo.render(appliance.confd_samples(observed, 0),
                        appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_log_disk_tight") == 1
  assert value(p, "f_log_disk_bytes", category="journal") == 190
  assert value(p, "f_log_disk_limit_bytes", category="journal") == 200
  assert value(p, "f_log_disk_limit_bytes", category="leases") is None

def test_backup_and_history_families():
  observed = dict(OBSERVED)
  observed["backups"] = {"count": 3, "bytes": 9000, "last_s": 500,
                         "runs_ok": {"schedule": True, "change": False}}
  observed["history"] = {"commits": 12, "behind": True, "push_s": 400,
                         "push_ok": False}
  p = parse(expo.render(appliance.confd_samples(observed, 0),
                        appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_backups") == 3
  assert value(p, "f_backup_bytes") == 9000
  assert value(p, "f_backup_last_timestamp_seconds") == 500
  assert value(p, "f_backup_last_run_ok", trigger="schedule") == 1
  assert value(p, "f_backup_last_run_ok", trigger="change") == 0
  assert value(p, "f_history_commits") == 12
  assert value(p, "f_history_behind") == 1
  assert value(p, "f_history_last_push_ok") == 0
  # Before the first push there is no result to say.
  observed["history"] = {"commits": 1, "push_ok": None}
  p = parse(expo.render(appliance.confd_samples(observed, 0),
                        appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_history_last_push_ok") is None

def test_no_window_is_zero_and_no_remaining():
  p = parse(expo.render(appliance.confd_samples({"confirm": {"open": False}},
                                                0),
                        appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_confirm_window_open", plane="system") == 0
  assert value(p, "f_confirm_window_remaining_seconds", plane="system") is None

# -- leases ------------------------------------------------------------------

def test_lease_file_parse():
  text = ("1100 AA:bb:cc:00:00:01 192.168.0.11 laptop 01:aa\n"
          "0 aa:bb:cc:00:00:02 192.168.0.12 * *\n"
          "garbage\n")
  got = appliance.parse_leases(text)
  assert got == {"aa:bb:cc:00:00:01": (1100, "192.168.0.11"),
                 "aa:bb:cc:00:00:02": (0, "192.168.0.12")}

def test_lease_events_by_kind():
  before = {"m1": (100, "10.0.0.1"), "m2": (100, "10.0.0.2"),
            "m3": (2000, "10.0.0.3"), "m4": (50, "10.0.0.4")}
  after = {"m1": (200, "10.0.0.1"), "m2": (100, "10.0.0.9"),
           "m5": (300, "10.0.0.5")}
  got = appliance.lease_events(before, after, now=1000)
  # m1 renewed; m2 at another address and m5 are new; m3 left before its
  # time; m4 ran out.
  assert got == {"new": 2, "renewed": 1, "released": 1, "expired": 1}

def test_leases_per_zone_and_counted_between_scrapes(tmp_path):
  path = tmp_path / "leases"
  now = [1000]
  leases = appliance.Leases(str(path), clock=lambda: now[0])
  ranges = appliance.dhcp_ranges(OBSERVED)
  errors = appliance.Errors()
  # No file: no DHCP served, nothing said.
  assert leases.samples(ranges, errors) == []
  path.write_text("2000 aa:00:00:00:00:01 192.168.0.11 a *\n"
                  "2000 aa:00:00:00:00:02 192.168.1.50 b *\n"
                  "500 aa:00:00:00:00:03 192.168.0.12 c *\n")
  first = parse(expo.render(leases.samples(ranges, errors),
                            appliance.APPLIANCE_CATALOGUE))
  assert value(first, "f_dhcp_leases", zone="lan") == 1
  assert value(first, "f_dhcp_leases", zone="other") == 1
  assert value(first, "f_dhcp_lease_events_total", kind="new") == 0
  path.write_text("3000 aa:00:00:00:00:01 192.168.0.11 a *\n"
                  "2000 aa:00:00:00:00:04 192.168.0.13 d *\n")
  now[0] = 1500
  second = parse(expo.render(leases.samples(ranges, errors),
                             appliance.APPLIANCE_CATALOGUE))
  assert value(second, "f_dhcp_leases", zone="lan") == 2
  assert value(second, "f_dhcp_lease_events_total", kind="renewed") == 1
  assert value(second, "f_dhcp_lease_events_total", kind="new") == 1
  assert value(second, "f_dhcp_lease_events_total", kind="released") == 1
  assert value(second, "f_dhcp_lease_events_total", kind="expired") == 1

# -- DNS ---------------------------------------------------------------------

def txt_reply(qid, text, rcode=0):
  header = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, 1, 0, 0)
  q = appliance.chaos_query("cachesize.bind", qid)[12:]
  data = text.encode()
  rr = (b"\xc0\x0c" + struct.pack(">HHIH", 16, 3, 0, len(data) + 1)
        + bytes([len(data)]) + data)
  return header + q + rr

def test_chaos_reply_parse():
  assert appliance.parse_txt_answer(txt_reply(7, "150"), 7) == "150"
  assert appliance.parse_txt_answer(txt_reply(7, "150"), 8) is None
  assert appliance.parse_txt_answer(txt_reply(7, "1", rcode=5), 7) is None

def test_dns_stats_against_a_fake_server():
  class Sock:
    def __init__(self):
      self.sent = []

    def settimeout(self, _t):
      pass

    def sendto(self, data, _addr):
      self.sent.append(data)

    def recvfrom(self, _n):
      qid = struct.unpack(">H", self.sent[-1][:2])[0]
      return txt_reply(qid, str(len(self.sent) * 10)), None

    def close(self):
      pass
  got = appliance.dns_stats(sock_factory=Sock)
  assert got == {"cachesize.bind": 10, "insertions.bind": 20,
                 "evictions.bind": 30, "misses.bind": 40, "hits.bind": 50}
  p = parse(expo.render(appliance.dns_samples(got),
                        appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_dns_queries_total", answered="cache") == 50
  assert value(p, "f_dns_queries_total", answered="forwarded") == 40

def test_dns_silent_is_down():
  class Sock:
    def settimeout(self, _t):
      pass

    def sendto(self, *_a):
      pass

    def recvfrom(self, _n):
      raise socket.timeout()

    def close(self):
      pass
  assert appliance.dns_stats(sock_factory=Sock) is None
  assert [(s.name, s.value) for s in appliance.dns_samples(None)] == [
    ("f_dns_up", 0)]

# -- NTP ---------------------------------------------------------------------

TRACKING = ("C0A80001,192.168.0.1,3,1765000000.123,-0.000012345,"
            "0.000001,0.00002,1.2,0.001,0.02,0.01,0.002,64.4,Normal\n")

def test_tracking_parse():
  got = appliance.parse_tracking(TRACKING)
  assert got == {"stratum": 3, "offset": -0.000012345, "leap": "Normal"}
  assert appliance.parse_tracking("506 Cannot talk to daemon") is None

def test_chrony_asked_over_the_loopback_command_port():
  seen = []

  def run(argv, **_kw):
    seen.append(argv)
    return subprocess.CompletedProcess(argv, 0, TRACKING, "")
  assert appliance.chrony_tracking(run)["stratum"] == 3
  assert seen[0][:5] == ["chronyc", "-c", "-n", "-h", "127.0.0.1"]

def test_ntp_samples():
  p = parse(expo.render(appliance.ntp_samples((True, 0.016), {
    "stratum": 3, "offset": -0.5, "leap": "Normal"}),
    appliance.APPLIANCE_CATALOGUE))
  assert value(p, "f_ntp_synchronized") == 1
  assert value(p, "f_ntp_offset_seconds") == -0.5
  assert value(p, "f_ntp_stratum") == 3
  assert value(p, "f_ntp_max_error_seconds") == 0.016

def test_kernel_clock_answers_on_linux():
  got = appliance.kernel_clock()
  assert got is None or isinstance(got[0], bool)

# -- processes ---------------------------------------------------------------

def test_processes_by_comm(tmp_path):
  for pid, comm in (("12", "f-confd"), ("40", "dnsmasq"), ("41", "dnsmasq"),
                    ("50", "bash")):
    d = tmp_path / pid
    d.mkdir()
    (d / "comm").write_text(comm + "\n")
    fields = ["0"] * 50
    fields[13 - 2] = "100"
    (d / "stat").write_text(f"{pid} ({comm}) S " + " ".join(fields[1:]))
  (tmp_path / "stat").write_text("btime 1000\n")
  found = appliance.find_processes(appliance.PROCESSES, str(tmp_path))
  assert found == {"f-confd": "12", "dnsmasq": "40"}
  names = {s.labels["process"] for s in
           appliance.process_samples_of(found, str(tmp_path))}
  assert names == {"f-confd", "dnsmasq"}

# -- settings and the whole scrape -------------------------------------------

def test_settings_file():
  got = appliance.read_settings("# f-digest: x\n\nenabled=1\nport=9999\n"
                                "bind=10.0.0.1\ntls=0\nauth=1\n")
  assert got == {"enabled": True, "port": 9999, "bind": "10.0.0.1",
                 "tls": False, "auth": True}
  assert appliance.read_settings("")["port"] == appliance.DEFAULT_PORT

class FakeConfd:
  def __init__(self, answer):
    self.answer = answer

  def call_json(self, command, args=(), timeout=10.0):
    assert command == "observe"
    if isinstance(self.answer, Exception):
      raise self.answer
    return self.answer

def exporter(tmp_path, confd_answer=OBSERVED):
  sysfs(tmp_path / "net", "lan0")
  (tmp_path / "proc").mkdir()
  return appliance.ApplianceExporter(
    fake_fd(), FakeConfd(confd_answer), appliance.Leases(
      str(tmp_path / "none")), sys_net=str(tmp_path / "net"),
    proc=str(tmp_path / "proc"), dns=lambda: None,
    kernel=lambda: (True, 0.1), tracking=lambda: None, clock=lambda: 1000,
    version="0.17.0", git_sha="abc")

def test_whole_scrape_renders(tmp_path):
  p = parse(exporter(tmp_path).text())
  assert value(p, "f_fd_up") == 1
  assert value(p, "f_confd_up") == 1
  assert value(p, "f_dns_up") == 0
  assert value(p, "f_build_info", component="f-metrics", version="0.17.0",
               git_sha="abc") == 1
  assert value(p, "f_interface_up", interface="lan0", zone="lan") == 1
  assert value(p, "f_metrics_scrape_errors_total", what="dns") == 1

def test_no_dns_served_is_not_a_missing_dns(tmp_path):
  p = parse(exporter(tmp_path, {**OBSERVED, "dns": False}).text())
  assert value(p, "f_dns_up") is None
  assert value(p, "f_metrics_scrape_errors_total", what="dns") == 0

def test_confd_down_is_said(tmp_path):
  p = parse(exporter(tmp_path, fdctl.FdUnreachable("x")).text())
  assert value(p, "f_confd_up") == 0
  assert value(p, "f_system_commits") is None

# -- the bind ----------------------------------------------------------------

def test_bind_follows_the_console_rule():
  seen = []

  def run(argv, **_kw):
    seen.append(argv)
    return subprocess.CompletedProcess(argv, 0, json.dumps(
      {"address": "192.168.0.1", "why": "zone lan admits"}), "")
  addr, why = appliance.resolve_bind(9890, run=run)
  assert addr == "192.168.0.1" and "lan" in why
  assert seen[0][1:5] == ["--resolve-bind", "metrics", "--port", "9890"]

def test_bind_unreadable_is_loopback():
  def run(argv, **_kw):
    raise OSError("no such file")
  addr, _why = appliance.resolve_bind(9890, run=run)
  assert addr == "127.0.0.1"

# -- auth and TLS ------------------------------------------------------------

def test_password_hash_round_trip():
  h = expo.hash_password("s3cret", iterations=1000)
  assert expo.check_password("s3cret", h)
  assert not expo.check_password("wrong", h)
  assert not expo.check_password("s3cret", "plain")

def serve(routes, auth=None, tls=None):
  ep = expo.Endpoint(routes, auth=auth, tls=tls, name="test")
  port = ep.start(0, "127.0.0.1")
  return ep, port

def basic(user, password):
  return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

def test_basic_auth_gate(tmp_path):
  users = tmp_path / "users"
  users.write_text("# x\nprom:" + expo.hash_password("pw", iterations=1000)
                   + "\n")
  ep, port = serve({"/metrics": lambda _p: (200, "ok\n", "text/plain")},
                   auth=expo.BasicAuth(str(users)))
  try:
    for header, want in ((None, 401), (basic("prom", "bad"), 401),
                         (basic("other", "pw"), 401),
                         (basic("prom", "pw"), 200)):
      c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
      c.request("GET", "/metrics",
                headers={"Authorization": header} if header else {})
      r = c.getresponse()
      r.read()
      assert r.status == want, header
      if want == 401:
        assert "Basic" in r.getheader("WWW-Authenticate")
    # A password changed in the file counts at once.
    users.write_text("prom:" + expo.hash_password("new", iterations=1000))
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", "/metrics", headers={"Authorization": basic("prom",
                                                                 "pw")})
    assert c.getresponse().status == 401
  finally:
    ep.close()

def test_empty_credentials_refuse_everyone(tmp_path):
  users = tmp_path / "users"
  users.write_text("# no account yet\n")
  assert not expo.BasicAuth(str(users)).allows(basic("a", "b"))

def make_cert(tmp_path):
  key = tmp_path / "k.pem"
  crt = tmp_path / "c.pem"
  done = subprocess.run(
    ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
     "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(key),
     "-out", str(crt), "-days", "1", "-subj", "/CN=127.0.0.1"],
    capture_output=True, check=False)
  if done.returncode != 0:
    pytest.skip("openssl is not here")
  return str(crt), str(key)

def test_tls_serves_the_given_certificate(tmp_path):
  crt, key = make_cert(tmp_path)
  ep, port = serve({"/metrics": lambda _p: (200, "ok\n", "text/plain")},
                   tls=(crt, key))
  try:
    ctx = ssl.create_default_context(cafile=crt)
    ctx.check_hostname = False
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=5,
                                    context=ctx)
    c.request("GET", "/metrics")
    assert c.getresponse().read() == b"ok\n"
    # Plain HTTP to the TLS port gets nothing it can read as HTTP.
    with pytest.raises((http.client.HTTPException, ConnectionError,
                        OSError)):
      p = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
      p.request("GET", "/metrics")
      p.getresponse().read()
  finally:
    ep.close()

# -- the confd client --------------------------------------------------------

def test_msgpack_round_trip():
  for v in (None, True, False, 0, 5, -3, -200, 300, 70000, 2**40, "",
            "x" * 40, "y" * 300, b"\x00\x01", b"z" * 70000, [1, "a"],
            list(range(20)), {"a": 1}, {str(i): i for i in range(20)}):
    assert confdctl.unpack(confdctl.pack(v)) == v

def test_request_envelope_shape():
  req = confdctl.unpack(confdctl.encode_request("observe", ["a"],
                                                request_id="r1"))
  assert req == {"envelope_version": 1, "id": "r1", "user": "", "role": "",
                 "session_id": None, "command": "observe", "args": ["a"],
                 "flags": {}}

def test_client_ok_and_error():
  def ok(_path, payload, _timeout):
    assert confdctl.unpack(payload)["command"] == "observe"
    return confdctl.pack({"envelope_version": 1, "id": "x", "status": "ok",
                          "data": b'{"commits": 3}', "error": None})
  assert confdctl.ConfdClient("s", ok).call_json("observe") == {"commits": 3}

  def refused(_path, _payload, _timeout):
    return confdctl.pack({"envelope_version": 1, "id": "x",
                          "status": "error", "data": b"",
                          "error": {"code": "bad", "message": "no",
                                    "hint": ""}})
  with pytest.raises(confdctl.ConfdError) as e:
    confdctl.ConfdClient("s", refused).call("observe")
  assert e.value.code == "bad"

def test_garbage_reply_is_a_protocol_error():
  with pytest.raises(fdctl.FdProtocolError):
    confdctl.ConfdClient("s", lambda *_a: b"\xc1").call("observe")
