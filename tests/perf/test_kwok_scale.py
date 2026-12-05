"""Unit tests for kwok_scale's workload, parsing and report."""

import ipaddress
import pathlib
import sys
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kwok_scale as ks  # noqa: E402
import svc_probe as sp  # noqa: E402

def test_node_address_and_cidr_are_distinct():
  """Every fake node has its own address and podCIDR, inside the ranges
  the cluster and the blackhole are made with, past the real nodes'."""
  addrs = {ks.node_address(i) for i in range(5000)}
  cidrs = {ks.pod_cidr(i) for i in range(5000)}
  assert len(addrs) == 5000 and len(cidrs) == 5000
  net = ipaddress.ip_network(ks.FAKE_NODE_NET)
  pods = ipaddress.ip_network(ks.POD_SUBNET)
  assert all(ipaddress.ip_address(a) in net for a in addrs)
  assert all(ipaddress.ip_network(c).subnet_of(pods) for c in cidrs)
  assert ks.pod_cidr(0) == "10.128.64.0/24"
  assert ks.node_address(0) == "100.64.0.1"

def test_pod_cidr_runs_out():
  """A /9 holds 32,768 /24s; past them is an error, not a wrap."""
  with pytest.raises(ValueError):
    ks.pod_cidr(32768 - ks.FAKE_CIDR_OFFSET)

def test_fake_node():
  """A fake node is kwok's, tainted, and publishes a WireGuard key."""
  n = ks.fake_node(7)
  meta = n["metadata"]
  assert meta["name"] == "kwok-00007"
  assert meta["labels"][ks.FAKE_LABEL] == ks.FAKE_VALUE
  key = meta["annotations"][ks.WG_KEY_ANNOTATION]
  assert len(__import__("base64").b64decode(key)) == 32
  assert meta["annotations"][ks.WG_ENDPOINT_ANNOTATION] == (
      f"{ks.node_address(7)}:{ks.WG_PORT}")
  assert n["spec"]["podCIDR"] == ks.pod_cidr(7)
  assert n["status"]["addresses"][0] == {"type": "InternalIP",
                                         "address": ks.node_address(7)}
  assert ks.fake_node(7, name="j")["metadata"]["name"] == "j"

def test_keys_differ_and_repeat():
  """Two nodes never share a key (the agent would drop both); a node's
  key is the same on every run."""
  assert len({ks.wg_public_key(i) for i in range(1000)}) == 1000
  assert ks.wg_public_key(3) == ks.wg_public_key(3)

def test_fake_pod_labels_follow_deployment():
  """Every REPLICAS consecutive pods share a label set and namespace;
  a churned pod keeps them."""
  a = ks.fake_pod(0, 0)
  b = ks.fake_pod(0, ks.REPLICAS - 1, gen=3)
  c = ks.fake_pod(0, ks.REPLICAS)
  assert a["metadata"]["labels"] == b["metadata"]["labels"]
  assert a["metadata"]["labels"] != c["metadata"]["labels"]
  assert b["metadata"]["name"] == "p00000-09-3"
  assert a["spec"]["nodeName"] == "kwok-00000"
  assert {t["key"] for t in a["spec"]["tolerations"]} >= {
      ks.FAKE_TAINT, "node.kubernetes.io/not-ready"}

def test_growth_is_incremental():
  """Growing in two steps creates what growing in one does."""
  one = ks.growth(0, 20)
  two = [ks.growth(0, 7), ks.growth(7, 20)]
  for kind in one:
    names = [(o["metadata"].get("namespace"), o["metadata"]["name"])
             for o in one[kind]]
    split = [(o["metadata"].get("namespace"), o["metadata"]["name"])
             for g in two for o in g[kind]]
    assert sorted(names) == sorted(split), kind

def test_expected_counts():
  """The workload's counts at 1,000 nodes."""
  e = ks.expected(1000)
  assert e["pods"] == 30000
  assert e["identities"] == e["services"] == 3000
  assert e["namespaces"] == e["policies"] == 100

def test_policy_entries():
  """Each namespace admits itself: the square of its label sets."""
  assert ks.policy_entries(10) == 30 * 30
  assert ks.policy_entries(1000) == 100 * 30 * 30
  # A partial namespace: 31 label sets are 30 + 1.
  nodes = (31 * ks.REPLICAS) // ks.PODS_PER_NODE + 1
  d = len(ks.deployments_for(nodes))
  assert ks.policy_entries(nodes) == 30 * 30 + (d - 30) ** 2

def test_collection_path():
  """Where each kind is created."""
  assert ks.collection_path(ks.fake_node(0)) == "/api/v1/nodes"
  assert ks.collection_path(ks.fake_pod(0, 0)) == (
      "/api/v1/namespaces/kw-0/pods")
  assert ks.collection_path(ks.policy_of("kw-1")) == (
      "/apis/networking.k8s.io/v1/namespaces/kw-1/networkpolicies")

def test_parse_proc_stat():
  """utime + stime + cutime + cstime, past a command with spaces."""
  text = "42 (f agent) S 1 2 3 4 5 6 7 8 9 10 100 20 3 4 20 0 1"
  assert ks.parse_proc_stat(text) == 127

def test_parse_proc_status():
  """RSS and its high-water mark, in kB."""
  st = ks.parse_proc_status("Name:\tpython3\nVmHWM:\t  2048 kB\n"
                            "VmRSS:\t  1024 kB\n")
  assert st == {"VmRSS": 1024, "VmHWM": 2048}

METRICS = """# HELP f_table_entries Entries
# TYPE f_table_entries gauge
f_table_entries{table="ipcache"} 625
f_table_capacity{table="ipcache"} 65536
f_table_entries{table="cluster"} 44
f_agent_syncs_total{result="ok"} 12
f_agent_syncs_total{result="failed"} 1
f_agent_wireguard_peers 21
f_agent_last_sync_seconds 0.25
f_other 3
"""

def test_metric_tables():
  """Entries and size per table; a missing size is None."""
  t = ks.metric_tables(ks.parse_metrics(METRICS))
  assert t == {"ipcache": [625, 65536], "cluster": [44, None]}

def test_metric_values():
  """The agent's gauges, labels folded into the key."""
  v = ks.metric_values(ks.parse_metrics(METRICS))
  assert v["f_agent_wireguard_peers"] == 21
  assert v["f_agent_syncs_total{result=failed}"] == 1
  assert "f_other" not in v

def test_parse_sync_lines():
  """The agent's `sync:` lines: ms, entries, Services planned."""
  text = ("2026-12-03T18:43:58.1Z 2026-12-03 INFO f-agent: sync: no "
          "compile, 3 table entries written, 0 endpoints relabelled, 1 of "
          "2 Services planned, 46 ms\nother\n"
          "x sync: COMPILED, 0 table entries written, 1 endpoints "
          "relabelled, 2 of 2 Services planned, 762 ms\n")
  assert ks.parse_sync_lines(text) == [(46, 3, 1, False),
                                       (762, 0, 2, True)]

def test_first_line_time():
  """The kubelet's timestamp of the first matching line, in UTC."""
  text = ("2026-12-03T18:43:56.023456789Z INFO wireguard: +100.64.0.1/32 "
          "table 249\n2026-12-03T18:43:57Z wireguard: +100.64.0.1/32\n")
  t = ks.first_line_time(text, "+100.64.0.1/32")
  assert t == pytest.approx(1796323436.023457, abs=1e-5)
  assert ks.first_line_time(text, "nothing") is None

def test_summarize():
  """Median, range and count; None is skipped."""
  assert ks.summarize([3, None, 1, 2]) == {"median": 2, "min": 1,
                                           "max": 3, "n": 3}
  assert ks.summarize([])["n"] == 0

def test_api_estimate():
  """One agent's traffic times the agents."""
  lists = {"pods": {"bytes": 2**20, "items": 10},
           "nodes": {"bytes": 2**20, "items": 1}}
  rest = {"pods": {"events": 10, "bytes": 2**20, "seconds": 10}}
  churn = {"pods": {"events": 100, "bytes": 10 * 2**20, "seconds": 10}}
  e = ks.api_estimate(lists, rest, churn, 1024)
  assert e["list_mib_per_agent"] == 2
  assert e["relist_all_gib"] == 2
  assert e["watch_rest_mibps"] == pytest.approx(102.4)
  assert e["watch_churn_mibps"] == pytest.approx(1024)
  assert e["events_rest_per_s"] == pytest.approx(1024)

def test_manifest_turns_wireguard_on():
  """The manifest gets the images and `encryption: wireguard`."""
  text = ks.manifest("img:1", "comp:1", "172.20.0.2")
  assert "encryption: wireguard\n" in text
  assert 'api-host: "172.20.0.2"\n  api-port: "6443"\n' in text
  assert "image: img:1" in text and "image: comp:1" in text
  # The manifest's comments name the registry; no image may.
  assert "image: ghcr.io/einheitdev" not in text

def test_report_renders_a_step():
  """The report has a column per step and survives missing parts."""
  step = {
      "nodes": 100, "counts": {**ks.expected(100),
                               "pol_in_entries": ks.policy_entries(100)},
      "rest": {"agent_rss_mib": 50, "agent_cores": 0.01,
               "passes_per_s": 0.2, "last_sync_ms": ks.summarize([5]),
               "fd_ws_mib": 90},
      "churn": {"agent_hwm_mib": 60, "agent_cores": 0.5,
                "passes_per_s": 8, "sync_ms": ks.summarize([10, 20])},
      "probes": {"service_create": ks.summarize([0.3, 0.31])},
      "tables": {"ipcache": [3100, 65536]},
      "metrics": {"f_agent_wireguard_peers": 101,
                  "f_agent_policy_stale": 0},
      "api": ks.api_estimate({}, {}, {}, 102),
  }
  text = ks.report({"steps": [step, {"nodes": 500}]})
  assert "| fake nodes | 100 | 500 |" in text
  assert "| ipcache | 3,100 / 65,536 | - |" in text
  want = ("| a new Service, created to first connection | 0.30 (0.30-0.31)"
          " | - |")
  assert want in text

def test_svc_probe_isolating_policy():
  """The probe's policy isolates `probe=a` and admits no pod."""
  p = sp.isolating_policy("x", {"probe": "a"})
  assert p["spec"]["podSelector"] == {"matchLabels": {"probe": "a"}}
  assert p["spec"]["policyTypes"] == ["Ingress"]
  peer = p["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"]
  assert peer == {"cni-bench-nobody": "x"}

class Clock:
  """A clock a stand-in probe moves."""

  def __init__(self):
    self.t = 0.0

  def __call__(self):
    return self.t

def test_svc_probe_wait_gone():
  """wait_gone returns when connections time out three times in a row,
  at the first of them; a lone timeout or a fast failure is not a
  refusal; None at the deadline."""
  clock = Clock()
  # (answer, seconds the attempt took)
  script = iter([("a", 0.01), (None, 0.25), ("a", 0.01), (None, 0.001),
                 (None, 0.25), (None, 0.25), (None, 0.25)])

  def probe(*_):
    answer, took = next(script)
    clock.t += took
    return answer
  assert sp.wait_gone("ip", 1, 50, clock=clock, probe=probe) == (
      pytest.approx(0.271))
  clock = Clock()

  def fast(*_):
    clock.t += 0.01
    return None
  assert sp.wait_gone("ip", 1, 0.5, clock=clock, probe=fast) is None

def test_svc_probe_policy(monkeypatch):
  """policy: create, wait to refuse, delete, wait to answer, per rep."""
  calls = []
  api = types.SimpleNamespace(
      call=lambda method, path, body=None: calls.append((method, path)))
  monkeypatch.setattr(sp, "wait_gone", lambda *a, **k: 1.0)
  monkeypatch.setattr(sp, "wait_for", lambda *a, **k: 2.0)
  monkeypatch.setattr(sp.time, "sleep", lambda _s: None)
  args = types.SimpleNamespace(reps=2, tag="t", backend="10.0.0.1",
                               port=9376, timeout=5.0)
  out = sp.policy(api, args)
  assert len(out["reps"]) == 2
  assert calls == [("POST", "/networkpolicies"),
                   ("DELETE", "/networkpolicies/probe-t-0"),
                   ("POST", "/networkpolicies"),
                   ("DELETE", "/networkpolicies/probe-t-1")]

def test_identity_reads():
  """Every pass, or capped at one per refresh interval."""
  step = {"identity_cm_bytes": 1000, "rest": {"passes_per_s": 0.2},
          "churn": {"passes_per_s": 2.0}}
  assert ks.identity_reads(step) == {"bytes": 1000, "rest_per_s": 0.2,
                                     "churn_per_s": 2.0}
  capped = ks.identity_reads(step, refresh=10.0)
  assert capped["rest_per_s"] == 0.1 and capped["churn_per_s"] == 0.1
  e = ks.api_estimate({}, {}, {}, 2**20, ks.identity_reads(step))
  assert e["identity_churn_mibps"] == pytest.approx(2000)

def test_identity_reads_when_watched():
  """Watched, the map is never read on a timer: what an agent is sent
  is in the watch figures."""
  step = {"identity_cm_bytes": 1000, "rest": {"passes_per_s": 0.2},
          "churn": {"passes_per_s": 2.0}}
  got = ks.identity_reads(step, refresh=10.0, watch=True)
  assert got["rest_per_s"] == 0 and got["churn_per_s"] == 0

def test_configmap_gets_counts_single_object_gets_only():
  text = "\n".join([
      'apiserver_request_total{code="200",resource="configmaps",'
      'scope="resource",verb="GET"} 7',
      'apiserver_request_total{code="404",resource="configmaps",'
      'scope="resource",verb="GET"} 1',
      'apiserver_request_total{code="200",resource="configmaps",'
      'scope="namespace",verb="LIST"} 50',
      'apiserver_request_total{code="200",resource="pods",'
      'scope="resource",verb="GET"} 99',
      'apiserver_response_sizes_sum{resource="configmaps",'
      'scope="resource",verb="GET"} 4096',
      'apiserver_response_sizes_sum{resource="configmaps",'
      'scope="cluster",verb="WATCH"} 1e9',
  ])
  assert ks.configmap_gets(ks.parse_metrics(text)) == (8, 4096)

def test_watch_mibps_of_one_watch():
  w = {"watch": {"identities": {"events": 2, "bytes": 2**20,
                                "seconds": 10.0}}}
  assert ks.watch_mibps(w, "identities", 100) == pytest.approx(10.0)
  assert ks.watch_mibps(w, "pods", 100) is None
  assert ks.watch_mibps({}, "identities", 100) is None

def test_with_query_adds_to_a_query_the_path_has():
  assert ks.with_query("/api/v1/pods", {"limit": 1}) == "/api/v1/pods?limit=1"
  assert ks.with_query("/x?fieldSelector=a%3Db", {"limit": 1}) == (
      "/x?fieldSelector=a%3Db&limit=1")

def test_the_report_shows_the_incremental_passes_where_recorded():
  doc = {"steps": [{"nodes": 10, "churn": {"incremental_per_s": 3.5},
                    "metrics": {
                      "f_agent_incremental_checks_total{result=equal}": 2.0,
                      "f_agent_incremental_checks_total{result=differs}":
                      0.0}},
                   {"nodes": 20, "churn": {}, "metrics": {}}]}
  text = ks.report(doc)
  assert "| of which incremental | 3.50 | - |" in text
  assert "| incremental checks, equal / differs | 2 / 0 | - |" in text
