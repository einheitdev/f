"""The metrics endpoint: the exposition format, what is read from fd and
from the agent, the reconciler's counts, and the HTTP server itself."""

import http.client
import json
import os
import pathlib
import re
import socket

import pytest

from f_agent import agent
from f_agent import fdctl
from f_agent import identity as ids
from f_agent import metrics
from f_agent import model
from f_agent import reconcile
from f_agent import translate

DOCS = pathlib.Path(__file__).resolve().parents[2] / "docs"

# One line of the exposition format, strictly: a comment, or a sample.
_SAMPLE = re.compile(
  r'^([a-zA-Z_:][a-zA-Z0-9_:]*)'
  r'(\{([a-zA-Z_][a-zA-Z0-9_]*="(\\.|[^"\\])*"'
  r'(,[a-zA-Z_][a-zA-Z0-9_]*="(\\.|[^"\\])*")*)\})?'
  r' (-?[0-9.e+-]+|NaN|[+-]Inf)$')

_LABEL_PAIR = r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"'

def parse(text):
  """{(name, frozenset(labels)): value}, checking every line's shape and
  that each family's HELP and TYPE come before its samples."""
  out = {}
  typed = {}
  assert text.endswith("\n")
  for line in text.splitlines():
    if line.startswith("# HELP "):
      continue
    if line.startswith("# TYPE "):
      _h, _t, name, kind = line.split(" ")
      assert kind in ("counter", "gauge")
      typed[name] = kind
      continue
    m = _SAMPLE.match(line)
    assert m, f"not a sample line: {line!r}"
    name = m.group(1)
    assert name in typed, f"{name} has no TYPE before it"
    labels = frozenset(re.findall(_LABEL_PAIR, m.group(3) or ""))
    key = (name, labels)
    assert key not in out, f"{key} twice"
    out[key] = float(m.group(7))
  return out

def value(parsed, name, **labels):
  """The value of one series, or None."""
  return parsed.get((name, frozenset(labels.items())))

# -- the renderer ------------------------------------------------------------

CAT = {"f_a_total": ("counter", "A \\ thing\nover two lines."),
       "f_b": ("gauge", "B.")}

def test_render_writes_help_and_type_before_each_family_in_order():
  text = metrics.render([metrics.Sample("f_b", 2),
                         metrics.Sample("f_a_total", 1, zone="x")], CAT)
  assert text == ("# HELP f_a_total A \\\\ thing\\nover two lines.\n"
                  "# TYPE f_a_total counter\n"
                  'f_a_total{zone="x"} 1\n'
                  "# HELP f_b B.\n# TYPE f_b gauge\nf_b 2\n")

def test_render_escapes_label_values():
  text = metrics.render([metrics.Sample("f_b", 1, pod='a"b\\c\nd')], CAT)
  assert 'f_b{pod="a\\"b\\\\c\\nd"} 1' in text
  parsed = parse(text)
  assert value(parsed, "f_b", pod='a\\"b\\\\c\\nd') == 1

def test_render_sorts_labels_and_formats_values():
  text = metrics.render([
    metrics.Sample("f_b", 0.25, z="1", a="2"),
    metrics.Sample("f_b", float("nan"), a="n"),
    metrics.Sample("f_b", float("inf"), a="i"),
    metrics.Sample("f_b", 3.0, a="f"),
    metrics.Sample("f_b", True, a="t")], CAT)
  assert 'f_b{a="2",z="1"} 0.25' in text
  assert 'f_b{a="n"} NaN' in text
  assert 'f_b{a="i"} +Inf' in text
  assert 'f_b{a="f"} 3\n' in text
  assert 'f_b{a="t"} 1\n' in text

def test_render_refuses_what_a_scraper_would_choke_on():
  with pytest.raises(ValueError, match="not in the catalogue"):
    metrics.render([metrics.Sample("f_c", 1)], CAT)
  with pytest.raises(ValueError, match="twice"):
    metrics.render([metrics.Sample("f_b", 1, a="x"),
                    metrics.Sample("f_b", 2, a="x")], CAT)
  with pytest.raises(ValueError, match="label name"):
    metrics.render([metrics.Sample("f_b", 1, **{"__name__": "x"})], CAT)
  with pytest.raises(ValueError, match="not valid"):
    metrics.render([metrics.Sample("f-b", 1)], {"f-b": ("gauge", "x")})

def test_render_of_nothing_is_empty():
  assert metrics.render([], CAT) == ""

def test_every_name_is_f_prefixed_and_every_counter_ends_in_total():
  for name, (kind, help_text) in metrics.CATALOGUE.items():
    # But the agent's own process series, by the names every exporter
    # gives them.
    assert name.startswith(("f_", "process_")), name
    assert (kind == "counter") == name.endswith("_total"), name
    assert help_text.endswith("."), name

def test_every_gauge_the_agent_sets_is_in_the_catalogue():
  """A gauge set by name and missing from the catalogue fails every scrape
  with a 500 (render refuses it): f_agent_last_sync_seconds and the
  Services table gauges once did, from their first pass on."""
  src = pathlib.Path(metrics.__file__).resolve().parent
  names = set()
  for f in src.glob("*.py"):
    names |= set(re.findall(r'stats\.set\(\s*"([a-z_0-9]+)"',
                            f.read_text(encoding="utf-8")))
  assert names, "no stats.set calls found"
  missing = sorted(n for n in names
                   if f"f_agent_{n}" not in metrics.CATALOGUE)
  assert not missing, f"set but not in the catalogue: {missing}"

def test_a_scrape_renders_after_a_pass_set_every_gauge():
  stats = metrics.AgentStats()
  stats.set("last_sync_seconds", 0.1)
  stats.set("services_unprogrammed", 0)
  stats.set("service_table_size", 4096, table="services")
  stats.set("service_table_wanted", 10, table="services")
  text = metrics.render(stats.samples())
  assert "f_agent_last_sync_seconds 0.1" in text

def test_every_metric_is_documented():
  doc = (DOCS / "observability.md").read_text(encoding="utf-8")
  missing = [n for n in metrics.CATALOGUE if f"`{n}`" not in doc]
  assert not missing, f"docs/observability.md does not list {missing}"

# -- fd ----------------------------------------------------------------------

STATUS = {
  "fd_version": "0.8.0", "fd_git_sha": "abc", "uptime_s": 77,
  "reloads": {"ok": 3, "failed": 1, "compiles": 0, "compile_failed": 0,
              "last_compile_ms": 0, "last_load_ms": 412.5,
              "last_ok_s": 1764500000, "last_attempt_s": 1764500000,
              "last_error": ""},
  "conntrack": {"entries": 12, "entries6": 3, "total_evicted": 40},
  "nat": {"enabled": True, "entries": 5, "max_entries": 65536,
          "installed": 9, "port_reallocated": 0, "refused": 1,
          "table_full": 0, "denat": 20, "icmp_error": 2,
          "total_reclaimed": 4, "entries6": 1, "max_entries6": 65536},
  "sockets": {"declared": True, "stats": {"connect": 8, "selected": 7}},
}
ENDPOINTS = {
  "zones": ["pods", "uplink"],
  "endpoints": [{"endpoint": "f1", "zone": "pods", "present": True},
                {"endpoint": "f2", "zone": "pods", "present": True},
                {"endpoint": "f3", "zone": "pods", "present": False},
                {"endpoint": "eth0", "zone": "uplink", "present": True}],
  "spoofed": {"src4": 2, "src6": 0, "arp": 1, "l2": 0},
  "services": {"translated": 100, "selected": 10, "no_backend": 1,
               "reversed": 99, "hairpin": 0, "error": 0, "filtered": 6},
}
TABLES = {"tables": [{"name": "ipcache", "count": 7, "max": 65536},
                     {"name": "learned", "max": 10}]}
COUNTERS = {"zones": [{"zone": "pods/tc_ingress", "counters": [
  {"name": "dns", "read": True, "packets": 5},
  {"name": "lost", "read": False, "packets": 0}]}]}

class FakeTransport:
  """fd's control socket: canned replies by opcode."""

  def __init__(self, replies, unreachable=False):
    self.replies = replies
    self.unreachable = unreachable
    self.asked = []

  def __call__(self, _path, payload, _timeout):
    op = payload[0]
    self.asked.append(op)
    if self.unreachable:
      raise fdctl.FdUnreachable("no fd")
    reply = self.replies.get(op)
    if reply is None:
      return b"garbage"
    return json.dumps(reply).encode()

def fake_fd(**kw):
  replies = {3: STATUS, 27: ENDPOINTS, 22: TABLES, 12: COUNTERS}
  replies.update(kw.pop("replies", {}))
  return fdctl.FdClient("/nowhere", transport=FakeTransport(replies, **kw))

def test_collect_fd_reads_every_part_of_fd():
  parsed = parse(metrics.render(metrics.collect_fd(fake_fd())))
  assert value(parsed, "f_fd_up") == 1
  assert value(parsed, "f_fd_info", version="0.8.0", git_sha="abc") == 1
  assert value(parsed, "f_reloads_total", result="ok") == 3
  assert value(parsed, "f_reloads_total", result="failed") == 1
  assert value(parsed, "f_reload_last_load_seconds") == 0.4125
  assert value(parsed, "f_conntrack_entries", family="ipv4") == 12
  assert value(parsed, "f_conntrack_entries", family="ipv6") == 3
  assert value(parsed, "f_nat_entries", family="ipv6") == 1
  assert value(parsed, "f_nat_events_total", event="refused") == 1
  assert value(parsed, "f_socket_lb_total", event="connect") == 8
  # Endpoints present, per zone; f3's veth is gone.
  assert value(parsed, "f_endpoints", zone="pods") == 2
  assert value(parsed, "f_endpoints", zone="uplink") == 1
  assert value(parsed, "f_endpoint_spoofed_total", reason="src4") == 2
  assert value(parsed, "f_service_packets_total", event="filtered") == 6
  assert value(parsed, "f_table_entries", table="ipcache") == 7
  assert value(parsed, "f_table_capacity", table="ipcache") == 65536
  # A learned table fd does not count is left out, not reported as 0.
  assert value(parsed, "f_table_entries", table="learned") is None
  assert value(parsed, "f_policy_counter_packets_total",
               zone="pods/tc_ingress", counter="dns") == 5
  assert value(parsed, "f_policy_counter_packets_total",
               zone="pods/tc_ingress", counter="lost") is None

def test_an_fd_that_does_not_answer_is_up_zero_and_nothing_else():
  samples = metrics.collect_fd(fake_fd(unreachable=True))
  assert [(s.name, s.value) for s in samples] == [("f_fd_up", 0)]

def test_a_part_fd_refuses_is_left_out_and_counted():
  stats = metrics.AgentStats()
  fd = fake_fd(replies={22: {"error": "no bundle"}, 12: None})
  parsed = parse(metrics.render(metrics.collect_fd(fd, stats)
                                + stats.samples()))
  assert value(parsed, "f_fd_up") == 1
  assert value(parsed, "f_conntrack_entries", family="ipv4") == 12
  assert not [k for k in parsed if k[0] == "f_table_entries"]
  assert value(parsed, "f_agent_scrape_errors_total", what="tables") == 1
  assert value(parsed, "f_agent_scrape_errors_total", what="counters") == 1

def test_an_older_fd_without_the_new_sections_still_renders():
  old = {k: v for k, v in STATUS.items() if k != "reloads"}
  fd = fake_fd(replies={3: old, 27: {"zones": ["pods"], "endpoints": []}})
  parsed = parse(metrics.render(metrics.collect_fd(fd)))
  assert value(parsed, "f_fd_up") == 1
  assert value(parsed, "f_endpoints", zone="pods") == 0
  assert not [k for k in parsed if k[0] == "f_reloads_total"]

# -- the agent ---------------------------------------------------------------

class Clock:
  def __init__(self):
    self.t = 1000.0

  def __call__(self):
    return self.t

def test_agent_stats_start_every_result_at_zero():
  stats = metrics.AgentStats()
  parsed = parse(metrics.render(stats.samples()))
  for r in ("ok", "failed"):
    assert value(parsed, "f_agent_syncs_total", result=r) == 0
  for r in ("ok", "compile_failed", "load_failed"):
    assert value(parsed, "f_agent_compiles_total", result=r) == 0
  assert value(parsed, "f_agent_last_sync_success_timestamp_seconds") == 0
  # No age before the first success: an age of 0 would read as fresh.
  assert value(parsed, "f_agent_last_sync_age_seconds") is None

def test_the_age_of_the_last_sync_moves_with_the_clock():
  mono, wall = Clock(), Clock()
  wall.t = 1764500000.0
  stats = metrics.AgentStats(clock=wall, monotonic=mono)
  stats.sync_ok()
  mono.t += 42
  parsed = parse(metrics.render(stats.samples()))
  assert value(parsed, "f_agent_last_sync_age_seconds") == 42
  assert value(parsed,
               "f_agent_last_sync_success_timestamp_seconds") == 1764500000
  assert value(parsed, "f_agent_syncs_total", result="ok") == 1

def test_observe_plan_sets_the_cluster_gauges():
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  c.namespaces["web"] = model.Namespace(
    "web", {"kubernetes.io/metadata.name": "web"})
  for i, app in enumerate(("fe", "fe", "be")):
    c.pods[f"web/p{i}"] = model.Pod("web", f"p{i}", labels={"app": app},
                                    ip=f"10.244.1.{10 + i}", node="n1",
                                    phase="Running")
  c.policies["web/fe"] = model.Policy("web", "fe", {
    "podSelector": {"matchLabels": {"app": "fe"}},
    "ingress": [{"from": [{"podSelector": {"matchLabels":
                                           {"app": "be"}}}]}]})
  plan = translate.translate(c, ids.Allocator(),
                             translate.Config(node_name="n1"))
  stats = metrics.AgentStats()
  metrics.observe_plan(stats, c, plan, {"f1": {}})
  parsed = parse(metrics.render(stats.samples()))
  assert value(parsed, "f_agent_identities") == 2
  assert value(parsed, "f_agent_pods", scope="cluster") == 3
  assert value(parsed, "f_agent_pods", scope="node") == 1
  assert value(parsed, "f_agent_network_policies") == 1
  assert value(parsed, "f_agent_selectors") == len(plan.selector_names())
  assert value(parsed, "f_agent_service_frontends", family="ipv4") == 0
  # No IPv6 Services table on an IPv4 cluster: no IPv6 series.
  assert value(parsed, "f_agent_service_frontends", family="ipv6") is None

# -- the reconciler's counts -------------------------------------------------

class FakeFd:
  def __init__(self):
    self.refuse_batch = False
    self.refuse_load = False
    self.refuse_attach = False

  def table_batch(self, _ops):
    return {"error": "full"} if self.refuse_batch else {"ok": True}

  def load_bundle(self, version):
    return {"error": "no"} if self.refuse_load else {"version": version}

  def endpoint_list(self):
    return {"endpoints": [], "zones": ["pods"]}

  def endpoint_attach(self, **_kw):
    return {"error": "gone"} if self.refuse_attach else {"ok": True}

def _reconciler(tmp_path, fail_compile=False):
  paths = reconcile.Paths(state_dir=str(tmp_path / "agent"),
                          compiled_dir=str(tmp_path / "compiled"),
                          record_dir=str(tmp_path / "cni"))
  config = translate.Config(node_name="n1",
                            table_dir=str(tmp_path / "tables"))

  def compiler(_fwl, _source, bundle):
    if fail_compile:
      raise reconcile.CompileError("syntax")
    import os
    os.makedirs(bundle)

  fd = FakeFd()
  return fd, reconcile.Reconciler(fd, config, paths, compiler=compiler)

def _cluster(n):
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  c.namespaces["web"] = model.Namespace(
    "web", {"kubernetes.io/metadata.name": "web"})
  for i in range(n):
    c.pods[f"web/p{i}"] = model.Pod("web", f"p{i}", labels={"app": "x"},
                                    ip=f"10.244.1.{10 + i}", node="n1",
                                    phase="Running")
  return c

def _sync(rec, alloc, c, records=None):
  plan = translate.translate(c, alloc, rec.config)
  return rec.sync(plan, records or {}, lambda _n: True)

def test_the_reconciler_counts_compiles_batches_and_entries(tmp_path):
  fd, rec = _reconciler(tmp_path)
  alloc = ids.Allocator()
  _sync(rec, alloc, _cluster(1))
  assert rec.stats.counter("compiles", result="ok") == 1
  assert rec.stats.gauge("last_compile_seconds") is not None
  _sync(rec, alloc, _cluster(4))
  assert rec.stats.counter("table_batches", result="ok") >= 1
  assert rec.stats.counter("table_entries") >= 3
  fd.refuse_batch = True
  with pytest.raises(RuntimeError):
    _sync(rec, alloc, _cluster(1))
  assert rec.stats.counter("table_batches", result="failed") == 1

def test_the_reconciler_counts_refused_compiles_and_loads(tmp_path):
  _fd, rec = _reconciler(tmp_path, fail_compile=True)
  _sync(rec, ids.Allocator(), _cluster(1))
  assert rec.stats.counter("compiles", result="compile_failed") == 1
  fd, rec = _reconciler(tmp_path / "b")
  fd.refuse_load = True
  _sync(rec, ids.Allocator(), _cluster(1))
  assert rec.stats.counter("compiles", result="load_failed") == 1
  assert rec.stats.counter("compiles", result="ok") == 0

def test_the_reconciler_counts_endpoint_updates(tmp_path):
  fd, rec = _reconciler(tmp_path)
  alloc = ids.Allocator()
  records = {"fabc": {"hostInterface": "fabc", "address": "10.244.1.10",
                      "mac": "02:00:00:00:00:02", "namespace": "web",
                      "pod": "p0"}}
  _sync(rec, alloc, _cluster(1), records)
  assert rec.stats.counter("endpoint_updates", result="ok") == 1
  fd.refuse_attach = True
  _sync(rec, alloc, _cluster(1), records)
  assert rec.stats.counter("endpoint_updates", result="failed") == 1

# -- the server --------------------------------------------------------------

def get(port, path):
  conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
  try:
    conn.request("GET", path)
    r = conn.getresponse()
    return r.status, r.getheader("Content-Type"), r.read().decode()
  finally:
    conn.close()

def test_the_exporter_serves_metrics_over_http():
  stats = metrics.AgentStats()
  stats.sync_ok()
  exp = metrics.Exporter(fake_fd(), stats)
  port = exp.start(0, "127.0.0.1")
  try:
    code, ctype, body = get(port, "/metrics")
    assert code == 200
    assert ctype == metrics.CONTENT_TYPE
    parsed = parse(body)
    assert value(parsed, "f_fd_up") == 1
    assert value(parsed, "f_agent_syncs_total", result="ok") == 1
    code, _ctype, body = get(port, "/nope")
    assert code == 404 and "/metrics" in body
  finally:
    exp.close()

def test_start_metrics_is_off_at_port_zero_and_survives_a_taken_port():
  args = agent.build_parser().parse_args(["--metrics-port", "0"])
  assert agent.start_metrics(args, fake_fd(), metrics.AgentStats()) is None
  with socket.socket() as taken:
    taken.bind(("127.0.0.1", 0))
    taken.listen()
    port = taken.getsockname()[1]
    args = agent.build_parser().parse_args(
      ["--metrics-port", str(port), "--metrics-address", "127.0.0.1"])
    assert agent.start_metrics(args, fake_fd(),
                               metrics.AgentStats()) is None

def test_the_metrics_address_is_every_one_a_literal_or_the_node():
  assert agent.metrics_host("", "172.18.0.2") is None
  assert agent.metrics_host(None, "") is None
  assert agent.metrics_host("node", "172.18.0.2") == "172.18.0.2"
  assert agent.metrics_host(" node ", "fd00::2 ") == "fd00::2"
  assert agent.metrics_host("10.0.0.1", "172.18.0.2") == "10.0.0.1"
  assert agent.metrics_host("[::1]", "") == "::1"
  for bad, host_ip in (("node", ""), ("node", "  "), ("eth0", "1.2.3.4"),
                       ("localhost", ""), ("node", "nonsense")):
    with pytest.raises(ValueError):
      agent.metrics_host(bad, host_ip)

def test_the_metrics_address_follows_the_environment(monkeypatch):
  args = agent.build_parser().parse_args([])
  assert args.metrics_address == "" and args.host_ip == ""
  monkeypatch.setenv("F_METRICS_ADDRESS", "node")
  monkeypatch.setenv("F_HOST_IP", "172.18.0.3")
  args = agent.build_parser().parse_args([])
  assert args.metrics_address == "node" and args.host_ip == "172.18.0.3"

def test_start_metrics_binds_what_the_address_says():
  started = []

  class Fake:
    """Records where it was asked to listen."""

    def __init__(self, *_args, **_kwargs):
      pass

    def start(self, port, host=None):
      started.append((port, host))

  def run(*argv):
    args = agent.build_parser().parse_args(list(argv))
    return agent.start_metrics(args, fake_fd(), metrics.AgentStats(),
                               make=Fake)

  assert run() is not None
  assert run("--metrics-address", "node", "--host-ip", "10.1.2.3")
  assert run("--metrics-address", "127.0.0.1")
  assert started == [(9890, None), (9890, "10.1.2.3"), (9890, "127.0.0.1")]
  # "node" with no address to bind serves nothing rather than every
  # address, and so does a typo.
  assert run("--metrics-address", "node") is None
  assert run("--metrics-address", "eth0") is None
  assert len(started) == 3

def test_metrics_on_the_node_address_are_not_on_loopback():
  args = agent.build_parser().parse_args(
    ["--metrics-port", "0", "--metrics-address", "node",
     "--host-ip", "127.0.0.2"])
  host = agent.metrics_host(args.metrics_address, args.host_ip)
  exp = metrics.Exporter(fake_fd(), metrics.AgentStats())
  try:
    port = exp.start(0, host)
  except OSError:
    pytest.skip("127.0.0.2 cannot be bound here")
  try:
    conn = http.client.HTTPConnection("127.0.0.2", port, timeout=5)
    conn.request("GET", "/metrics")
    assert conn.getresponse().status == 200
    conn.close()
    with pytest.raises(OSError):
      socket.create_connection(("127.0.0.1", port), timeout=2).close()
  finally:
    exp.close()

def test_the_port_defaults_and_follows_the_environment(monkeypatch):
  assert agent.build_parser().parse_args([]).metrics_port == 9890
  monkeypatch.setenv("F_METRICS_PORT", "9123")
  assert agent.build_parser().parse_args([]).metrics_port == 9123

# -- processes ---------------------------------------------------------------

STAT = ("42 (f-agent (x)) S 1 42 42 0 -1 4194560 100 0 0 0 250 150 0 0 20 "
        "0 4 0 1000 123456789 300 18446744073709551615")

def test_a_stat_line_is_read_past_its_command_name():
  got = metrics.parse_stat(STAT, ticks=100, page=4096, btime=1.7e9)
  assert got == {"cpu": 4.0, "rss": 300 * 4096, "vsize": 123456789.0,
                 "start": 1.7e9 + 10}
  assert metrics.parse_stat("nonsense", 100, 4096, 0) == {}

def test_the_process_series(tmp_path):
  files = {"/p/self/stat": STAT, "/p/stat": "cpu 1 2\nbtime 1700000000\n",
           "/p/self/limits": "Limit Soft Hard Units\nMax open files "
           "      1048576              1048576              files\n"}
  got = {s.name: s.value for s in metrics.process_samples(
    "/p", read=files.__getitem__, listdir=lambda _p: ["0", "1", "2"])}
  assert got["process_resident_memory_bytes"] == 300 * os.sysconf(
    "SC_PAGE_SIZE")
  assert got["process_open_fds"] == 3
  assert got["process_max_fds"] == 1048576
  assert got["process_start_time_seconds"] > 1700000000
  # And of this very process, rendered.
  text = metrics.render(metrics.process_samples())
  assert "process_resident_memory_bytes" in text
  assert "process_cpu_seconds_total" in text

def test_no_proc_is_no_series():
  def missing(_path):
    raise OSError("no /proc")
  assert metrics.process_samples(read=missing) == []

def test_fds_process_facts_are_its_own_series():
  got = {s.name: s.value for s in metrics.fd_status_samples(
    {"fd_version": "0.15.0", "process": {
      "cpu_seconds": 1.5, "resident_bytes": 17 << 20, "virtual_bytes": 1,
      "start_time_s": 1.7e9, "open_fds": 12}})}
  assert got["f_fd_process_resident_memory_bytes"] == 17 << 20
  assert got["f_fd_process_open_fds"] == 12
  # An older fd says nothing of it.
  assert not any(n.startswith("f_fd_process") for n in (
    s.name for s in metrics.fd_status_samples({"fd_version": "0.14.0"})))

def test_the_agents_info_names_its_version(tmp_path):
  from f_agent import status
  sha = tmp_path / "GIT_SHA"
  sha.write_text("abc123def456\n")
  assert status.agent_git_sha(str(sha)) == "abc123def456"
  assert status.agent_git_sha(str(tmp_path / "none")) == ""
  stats = metrics.AgentStats()
  stats.info = {"node": "n1", "version": "0.15.0", "git_sha": "abc"}
  text = metrics.render(stats.samples())
  assert 'f_agent_info{git_sha="abc",node="n1",version="0.15.0"} 1' in text
