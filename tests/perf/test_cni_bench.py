"""Unit tests for cni_bench's parsing, aggregation and manifests."""

import json
import pathlib
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cni_bench as cb  # noqa: E402
import svc_probe as sp  # noqa: E402

IPERF_TCP = json.dumps({
    "start": {"test_start": {"protocol": "TCP"}},
    "end": {"sum_sent": {"bits_per_second": 9.9e9, "retransmits": 12},
            "sum_received": {"bits_per_second": 9.8e9}},
})
IPERF_UDP = json.dumps({
    "start": {"test_start": {"protocol": "UDP"}},
    "end": {"sum": {"bytes": 1, "seconds": 1},
            "sum_received": {"bytes": 64_000_000, "seconds": 10.0,
                             "lost_percent": 4.5}},
})
NETPERF = """MIGRATED TCP REQUEST/RESPONSE TEST from 0.0.0.0 to 10.8.1.4
50th Percentile Latency Microseconds,90th Percentile Latency Microseconds,\
99th Percentile Latency Microseconds,Mean Latency Microseconds,\
Transaction Rate Tran/s
48,61,102,52.71,18960.33
"""
STAT = """cpu  100 0 50 1000 0 0 10 5 0 0
8
cpu  300 0 150 1600 0 0 60 5 0 0
"""

def test_parse_iperf3_tcp():
  """TCP: the receiver's rate and the sender's retransmits."""
  r = cb.parse_iperf3(IPERF_TCP)
  assert r == {"gbps": pytest.approx(9.8), "retransmits": 12}

def test_parse_iperf3_udp():
  """UDP: what the receiver got, as packets and Gb/s, and the loss."""
  r = cb.parse_iperf3(IPERF_UDP)
  assert r["pps"] == pytest.approx(100_000)
  assert r["gbps"] == pytest.approx(0.0512)
  assert r["loss_pct"] == 4.5

def test_parse_iperf3_error():
  """An error iperf3 reports is raised, not read as a zero."""
  with pytest.raises(ValueError, match="busy"):
    cb.parse_iperf3(json.dumps({"error": "the server is busy"}))

def test_parse_netperf():
  """The values line after the names line; banner ignored."""
  r = cb.parse_netperf(NETPERF)
  assert r["p50_latency"] == 48
  assert r["p99_latency"] == 102
  assert r["transaction_rate"] == pytest.approx(18960.33)

def test_parse_netperf_without_values():
  """No values line is an error."""
  with pytest.raises(ValueError):
    cb.parse_netperf("establish control: are you sure there is a netserver")

def test_parse_proc_stat():
  """Cores used between two snapshots, out of the cpuN count."""
  r = cb.parse_proc_stat(STAT)
  # 950 jiffies passed (steal counted in the total, not as busy), 350
  # of them busy: 200 user, 100 system, 50 softirq; on 8 CPUs.
  assert r["ncpu"] == 8
  assert r["busy"] == pytest.approx((200 + 100 + 50) / 950 * 8)
  assert r["softirq"] == pytest.approx(50 / 950 * 8)
  assert r["system"] == pytest.approx(100 / 950 * 8)

def test_parse_proc_stat_needs_two():
  """One snapshot is an error."""
  with pytest.raises(ValueError):
    cb.parse_proc_stat("cpu  1 2 3 4\n8\n")

def test_summarize():
  """Median, range and spread; failures counted apart."""
  s = cb.summarize([10.0, 12.0, None, 11.0])
  assert s == {"n": 3, "failed": 1, "median": 11.0, "min": 10.0,
               "max": 12.0, "spread_pct": pytest.approx(200 / 11)}

def test_summarize_nothing():
  """No measurement leaves the statistics empty."""
  s = cb.summarize([None])
  assert s["median"] is None and s["failed"] == 1

def test_aggregate():
  """Runs group by path and test; CPU summarized per node."""
  runs = [{"path": "service", "test": "tcp_rr", "kind": "netperf",
           "result": {"p50_latency": v, "transaction_rate": 1.0},
           "cpu": {"a": {"busy": 1.0, "softirq": 0.5}, "b": None}}
          for v in (40, 50, 60)]
  runs.append({"path": "service", "test": "tcp_rr", "kind": "netperf",
               "result": None, "cpu": {}})
  s = cb.aggregate(runs)["service"]["tcp_rr"]
  assert s["p50_latency"]["median"] == 50
  assert s["p50_latency"]["failed"] == 1
  assert s["cpu_a_busy"]["median"] == 1.0
  assert s["cpu_b_busy"]["n"] == 0

def test_parse_quantity_bytes():
  """Binary and decimal suffixes."""
  assert cb.parse_quantity_bytes("12Mi") == 12 * 2**20
  assert cb.parse_quantity_bytes("3G") == 3e9
  assert cb.parse_quantity_bytes("100") == 100

def test_agent_usage():
  """Only kube-system pods of known groups; containers summed."""
  summary = {"pods": [
      {"podRef": {"namespace": "kube-system", "name": "f-ab12c"},
       "containers": [
           {"memory": {"workingSetBytes": 100},
            "cpu": {"usageCoreNanoSeconds": 5}},
           {"memory": {"workingSetBytes": 50},
            "cpu": {"usageCoreNanoSeconds": 7}}]},
      {"podRef": {"namespace": "kube-system", "name": "kube-proxy-n1"},
       "containers": [{"memory": {"workingSetBytes": 30}, "cpu": {}}]},
      {"podRef": {"namespace": "default", "name": "f-zzzzz"},
       "containers": [{"memory": {"workingSetBytes": 999}}]},
      {"podRef": {"namespace": "kube-system", "name": "f-agent-config"},
       "containers": []},
  ]}
  u = cb.agent_usage(summary)
  assert u["f"] == {"pods": ["f-ab12c"], "memory_bytes": 150, "cpu_ns": 12}
  assert u["kube-proxy"]["memory_bytes"] == 30
  assert "calico" not in u

def test_detect_cni():
  """Each CNI by its pods; kube-proxy apart."""
  assert cb.detect_cni(["f-ab12c", "kube-proxy-x"]) == ("f", True)
  assert cb.detect_cni(["anetd-q2w3e"]) == ("dataplane-v2", False)
  assert cb.detect_cni(["calico-node-abcde", "kube-proxy-y"]) == (
      "calico", True)
  assert cb.detect_cni(["cilium-operator-6d9f-x", "cilium-envoy-ab1cd",
                        "cilium-q2w3e", "kube-proxy-z"]) == ("cilium", True)
  assert cb.detect_cni(["coredns-1"]) == ("unknown", False)

def test_command():
  """The argv of each kind of test."""
  argv = cb.command("iperf_tcp", "tcp_stream_8", "10.0.0.1", 15)
  assert argv[:3] == ["iperf3", "-c", "10.0.0.1"]
  assert argv[argv.index("-P") + 1] == "8"
  udp = cb.command("iperf_udp", "udp_64", "10.0.0.1", 10)
  assert "-u" in udp and udp[udp.index("-l") + 1] == "64"
  crr = cb.command("netperf", "tcp_crr", "10.0.0.1", 10)
  assert crr[crr.index("-t") + 1] == "TCP_CRR"
  # The data port is fixed, so a Service can carry it.
  assert f",{cb.NETPERF_DATA_PORT}" in crr

def test_duration_of():
  """CRR and UDP are capped at ten seconds."""
  assert cb.duration_of("tcp_rr", 15) == 15
  assert cb.duration_of("tcp_crr", 15) == 10
  assert cb.duration_of("udp_64", 5) == 5

def test_manifests():
  """Pods pinned as documented; each Service selects one backend."""
  m = cb.manifests(["a", "b", "c"], "print()")
  pods = {i["metadata"]["name"]: i for i in m["items"]
          if i["kind"] == "Pod"}
  assert pods["client"]["spec"]["nodeName"] == "a"
  assert pods["srv-same"]["spec"]["nodeName"] == "a"
  assert pods["srv-cross"]["spec"]["nodeName"] == "b"
  assert pods["srv-svc"]["spec"]["nodeName"] == "b"
  svcs = {i["metadata"]["name"]: i["spec"]["selector"] for i in m["items"]
          if i["kind"] == "Service"}

  def matching(sel):
    return [n for n, p in pods.items()
            if sel.items() <= p["metadata"]["labels"].items()]

  # The tests' Service has a backend of its own; the collision check's
  # is srv-cross, which the direct tests use.
  assert matching(svcs["bench-svc"]) == ["srv-svc"]
  assert matching(svcs["bench-svc-cross"]) == ["srv-cross"]
  # The policies select srv-cross only.
  policy = cb.policies(1)["items"][0]["spec"]["podSelector"]["matchLabels"]
  assert matching(policy) == ["srv-cross"]

def test_setup_refuses_to_go_ready_without_its_tools(tmp_path):
  """A pod whose install failed exits before /tmp/ready; with every tool
  on PATH it goes on."""
  script = cb.bench_pod("x", "n", {}, serve=False)["spec"]["containers"][
      0]["command"][2]
  start = script.index("command -v")
  assert start < script.index("touch /tmp/ready")
  check = "set -e; " + script[start:].split(";")[0] + "; echo ready"
  bash = shutil.which("bash")

  def run():
    return subprocess.run([bash, "-c", check], env={"PATH": str(tmp_path)},
                          capture_output=True, text=True, check=False)

  r = run()
  assert r.returncode != 0 and "ready" not in r.stdout
  for tool in ("netperf", "netserver", "iperf3", "python3", "ip"):
    stub = tmp_path / tool
    stub.write_text("#!/bin/sh\n")
    stub.chmod(0o755)
  r = run()
  assert r.returncode == 0 and r.stdout == "ready\n"

def test_policies():
  """count non-matching policies and the client's, all on the server."""
  items = cb.policies(3)["items"]
  assert len(items) == 4
  assert all(i["spec"]["podSelector"]["matchLabels"] == {"app": "bench-srv"}
             for i in items)
  peers = [i["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"]
           for i in items]
  assert peers[-1] == {"role": "client"}
  assert {"bench-np": "0"} in peers

def test_scale_manifests():
  """Scale backends on C, probe-a on B, probe-b on C."""
  items = cb.scale_manifests(["a", "b", "c"])["items"]
  nodes = {i["metadata"]["name"]: i["spec"]["nodeName"] for i in items}
  assert nodes == {"scale-0": "c", "scale-1": "c", "probe-a": "b",
                   "probe-b": "c"}

def test_svc_probe_service():
  """svc_probe's Service selects as asked and forwards to the backends."""
  s = sp.service("x", {"app": "scale"})
  assert s["spec"]["selector"] == {"app": "scale"}
  assert s["spec"]["ports"][0]["targetPort"] == cb.SCALE_PORT

def test_svc_probe_wait_for_deadline(monkeypatch):
  """wait_for gives up at the deadline and returns None."""
  monkeypatch.setattr(sp, "hello", lambda ip, port: None)
  monkeypatch.setattr(sp.time, "sleep", lambda s: None)
  ticks = iter(range(100))
  assert sp.wait_for("1.2.3.4", 80, "x", 5,
                     clock=lambda: next(ticks)) is None

def test_svc_probe_wait_for_match(monkeypatch):
  """wait_for skips answers that are not the one wanted."""
  answers = iter([None, "probe-a", "probe-b"])
  monkeypatch.setattr(sp, "hello", lambda ip, port: next(answers))
  monkeypatch.setattr(sp.time, "sleep", lambda s: None)
  ticks = iter(range(100))
  assert sp.wait_for("1.2.3.4", 80, "probe-b", 50,
                     clock=lambda: next(ticks)) == 3

def test_merge():
  """f, then Dataplane V2, then Calico, then the rest; notes kept."""
  docs = [{"cluster": {"cni": c}}
          for c in ("zz", "calico", "f", "dataplane-v2")]
  m = cb.merge(docs, "n")
  assert [c["cluster"]["cni"] for c in m["clusters"]] == [
      "f", "dataplane-v2", "calico", "zz"]
  assert m["notes"] == "n"

def test_svc_probe_collide():
  """The direct connection reuses the ClusterIP one's source port."""
  calls = []

  def connect(ip, port, sport):
    calls.append((ip, port, sport))
    return {"ok": ip != "10.0.0.2" or sport != 41000}

  args = sp.argparse.Namespace(vip="34.0.0.1", backend="10.0.0.2",
                               port=12865, sport=41000, wait=0)
  out = sp.collide(args, connect=connect, sleep=lambda s: None)
  assert calls[2] == ("34.0.0.1", 12865, 41000)
  assert calls[3] == ("10.0.0.2", 12865, 41000)
  assert out["control_1"]["ok"] and out["control_2"]["ok"]
  assert out["direct_after_vip_ok"] is False

def test_fmt_summary():
  """Median with range; failures noted; nothing measured is a dash."""
  s = cb.summarize([1.0, 2.0, 3.0])
  assert cb.fmt_summary(s, 1, ".1f") == "2.0 (1.0-3.0)"
  assert cb.fmt_summary(cb.summarize([None, None]), 1, ".1f") == (
      "failed (2 of 2)")
  assert cb.fmt_summary(None, 1, ".1f") == "-"

def test_report():
  """One column per cluster; a failed probe reads as never."""
  def cluster(label, rate, create):
    runs = [{"path": "cross_node", "test": "tcp_crr", "kind": "netperf",
             "result": {"transaction_rate": rate},
             "cpu": {"a": {"busy": 1.0, "softirq": 0.5},
                     "b": {"busy": 1.0, "softirq": 0.5}}}]
    return {"label": label, "summary": cb.aggregate(runs),
            "cluster": {"cni": label},
            "idle_cpu": {"a": {"busy": 0.1}, "b": {"busy": 0.1}},
            "checks": {"collision": {"direct_after_vip_ok": True}},
            "scale": {"steps": [{"total": 0, "probe": {"reps": [
                {"create_to_connect_s": create, "backend_change_s": 0.1}]}}]}}
  doc = cb.merge([cluster("f", 4000.0, None), cluster("x", 3000.0, 0.5)])
  text = cb.report(doc)
  assert "| | f | x |" in text
  assert "| TCP_CRR, conn/s | 4,000 | 3,000 |" in text
  assert "| across nodes, TCP_CRR | 1.80 (1.00) | 1.80 (1.00) |" in text
  assert "created to first connection | never, 1 of 1 never | 0.50" in text
  assert "| collision | connects | connects |" in text

def test_fmt_cores():
  """Nanoseconds of CPU over the seconds between snapshots, per node."""
  before = {"time": 100.0, "nodes": {"n1": {"f": {"cpu_ns": 0}},
                                     "n2": {"f": {"cpu_ns": 0}}}}
  after = {"time": 110.0, "nodes": {"n1": {"f": {"cpu_ns": 10e9}},
                                    "n2": {"f": {"cpu_ns": 30e9}}}}
  assert cb.fmt_cores(before, after, "f") == "2.00"
  assert cb.fmt_cores(before, after, "calico") == "-"

METRICS = """# HELP f_agent_policy_stale 1 while ...
# TYPE f_agent_policy_stale gauge
f_agent_policy_stale 0
f_agent_policy_stale_policies 0
f_agent_compiles_total{result="ok"} 3
f_agent_compiles_total{result="compile_failed"} 0
f_agent_services 12
"""

def test_parse_metrics():
  """Only the named metrics, every series of each, labels kept."""
  r = cb.parse_metrics(METRICS)
  assert r == {"f_agent_policy_stale": 0.0,
               "f_agent_policy_stale_policies": 0.0,
               'f_agent_compiles_total{result="ok"}': 3.0,
               'f_agent_compiles_total{result="compile_failed"}': 0.0}

def test_report_leaves_out_per_node_detail():
  """A check's nested per-node dict is not printed in the table."""
  doc = {"clusters": [{"label": "f", "checks": {"policy_1000": {
      "client_allowed": True, "agent_metrics": {"n1": {"x": 1.0}}}}}]}
  text = cb.report(doc)
  assert "client_allowed True" in text
  assert "agent_metrics" not in text
