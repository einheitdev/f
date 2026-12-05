#!/usr/bin/env python3
"""A CNI's datapath, measured the same way on any Kubernetes cluster.

Runs against whatever cluster `--kubeconfig` / `--context` name, with
only kubectl on the machine running it. Everything the benchmark needs
runs in pods of namespace `cni-bench`, pinned to nodes by `nodeName`:

  node A: `client`, and `srv-same` (the same-node server);
  node B: `srv-cross` (the cross-node server, also the only backend of
    the ClusterIP Service `bench-svc`, and the server NetworkPolicy
    selects);
  node C: the backends of the Service-programming test.

The pods are `ubuntu:24.04` with iperf3, netperf and python3 installed
at start (no image is built), and the scale backends agnhost.

Each repetition runs, over each path (same node, cross node, through
the ClusterIP, and cross node with `--policies` NetworkPolicies selecting
the server plus the one that admits the client; one phase per count of
`--policies`):

  * TCP throughput, iperf3, one stream and eight;
  * TCP_RR latency (p50, p90, p99) and rate, netperf, 1-byte messages;
  * TCP_CRR, netperf: a connection per transaction;
  * UDP, iperf3, 64-byte datagrams at full speed from 4 streams: the
    rate the receiver got, and the loss.

While each test runs, node A's and node B's CPU is read from /proc/stat
(in the client and srv-cross pods, which see the node's counters), over
the test's steady-state window. The CNI's own pods' memory and CPU come
from the kubelet's summary API.

Then the Service-programming test (`--scale`, e.g. 1000,4000): from the
client pod, svc_probe.py creates Services in batches up to each total,
each selecting two backends on node C, and times how long the last one
takes to answer through its ClusterIP; at each total it then times, five
times, a new Service's creation to its first connection, and a change of
its selector to the backend answering instead.

Writes everything, raw results and medians, to `--out` as JSON. The
namespace is deleted at the end unless `--keep`.

  tests/perf/cni_bench.py --kubeconfig ~/.kube/config --label f \\
      --out docs/perf-data/cni-gke-f.json
"""

import argparse
import datetime
import json
import pathlib
import re
import shlex
import statistics
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
NAMESPACE = "cni-bench"
IMAGE = "ubuntu:24.04"
AGNHOST = "registry.k8s.io/e2e-test-images/agnhost:2.53"
NETPERF_PORT = 12865
NETPERF_DATA_PORT = 12866
IPERF_PORT = 5201
SCALE_PORT = 9376
NETPERF_FIELDS = ("P50_LATENCY", "P90_LATENCY", "P99_LATENCY",
                  "MEAN_LATENCY", "TRANSACTION_RATE")

# What each pod installs before it reports ready. tcp_tw_reuse and the
# wide port range keep TCP_CRR's TIME_WAITs from running the client out
# of ports between repetitions. If every install attempt failed, the
# last line exits the container, which then restarts and tries again,
# rather than a pod without its tools going ready and every test of the
# run failing (as one did on GKE on 2026-12-05).
SETUP = (
    "set -e; "
    "echo 1 > /proc/sys/net/ipv4/tcp_tw_reuse; "
    "echo '1024 65000' > /proc/sys/net/ipv4/ip_local_port_range; "
    "export DEBIAN_FRONTEND=noninteractive; "
    "for i in 1 2 3 4 5; do timeout 120 apt-get update -q && break; "
    "sleep 5; done; "
    "for i in 1 2 3; do timeout 300 apt-get install -y -q "
    "--no-install-recommends netperf iperf3 python3 iproute2 >/dev/null "
    "&& break; sleep 5; done; "
    "command -v netperf netserver iperf3 python3 ip >/dev/null; "
)
SERVE = (f"netserver -p {NETPERF_PORT}; "
         f"iperf3 -s -p {IPERF_PORT} -D; ")

# The tests, by name: (kind, tool arguments after the target).
TESTS = {
    "tcp_stream_1": "iperf_tcp",
    "tcp_stream_8": "iperf_tcp",
    "tcp_rr": "netperf",
    "tcp_crr": "netperf",
    "udp_64": "iperf_udp",
}
PATHS = ("same_node", "cross_node", "service")
POLICY_TESTS = ("tcp_stream_1", "tcp_rr", "tcp_crr")

# The pods of each CNI, as the kubelet names them in kube-system.
AGENTS = {
    "f": r"^f-[a-z0-9]{5}$",
    "dataplane-v2": r"^anetd-",
    "calico": r"^calico-",
    # Upstream Cilium: the agent, cilium-envoy and the GKE node-init, one
    # of each per node; not the operator, a Deployment on one node.
    "cilium": r"^cilium-(?!operator)",
    "kube-proxy": r"^kube-proxy-",
}

# --- Pure parts: result parsing and aggregation -------------------------

def parse_iperf3(text, length=64):
  """Reads iperf3's JSON output (-J).

  Args:
    text: The output.
    length: The UDP datagram size, to turn bytes into packets.

  Returns:
    For TCP: gbps (received), retransmits. For UDP: pps and gbps the
    receiver got, and loss_pct.

  Raises:
    ValueError: iperf3 reported an error or the output is not its JSON.
  """
  d = json.loads(text)
  if d.get("error"):
    raise ValueError(f"iperf3: {d['error']}")
  end = d["end"]
  proto = d["start"]["test_start"]["protocol"]
  if proto == "TCP":
    rx = end["sum_received"]
    return {"gbps": rx["bits_per_second"] / 1e9,
            "retransmits": end["sum_sent"].get("retransmits")}
  rx = end.get("sum_received") or end["sum"]
  secs = rx["seconds"] or 1.0
  return {"pps": rx["bytes"] / length / secs,
          "gbps": rx["bytes"] * 8 / secs / 1e9,
          "loss_pct": rx.get("lost_percent")}

def parse_netperf(text, fields=NETPERF_FIELDS):
  """Reads netperf's output for `-o <fields>`.

  netperf prints the selectors' names on one line and their values on
  the next, comma-separated, after an optional banner.

  Args:
    text: The output.
    fields: The selectors asked for, in order.

  Returns:
    {selector in lower case: value}; latencies are microseconds, the
    rate transactions per second.

  Raises:
    ValueError: No line of values was found.
  """
  for line in reversed(text.strip().splitlines()):
    parts = [p.strip() for p in line.split(",")]
    if len(parts) != len(fields):
      continue
    try:
      values = [float(p) for p in parts]
    except ValueError:
      continue
    return {f.lower(): v for f, v in zip(fields, values)}
  raise ValueError(f"netperf: no values in {text!r}")

def parse_cpu_line(line):
  """Reads the aggregate `cpu` line of /proc/stat.

  Args:
    line: "cpu  user nice system idle iowait irq softirq steal ...".

  Returns:
    {total, idle, busy, softirq, system} in jiffies, steal excluded
    from busy and kept apart.
  """
  f = [int(x) for x in line.split()[1:]]
  f += [0] * (8 - len(f))
  user, nice, system, idle, iowait, irq, softirq, steal = f[:8]
  total = sum(f[:8])
  return {"total": total, "idle": idle + iowait,
          "busy": user + nice + system + irq + softirq,
          "softirq": softirq + irq, "system": system, "steal": steal}

def parse_proc_stat(text):
  """Reads two snapshots of /proc/stat's cpu lines.

  Args:
    text: Output of reading /proc/stat twice: the `cpu` line, then the
      count of `cpuN` lines, then the `cpu` line again.

  Returns:
    {busy, softirq, system} as CPU cores used on average between the two
    snapshots, and ncpu.

  Raises:
    ValueError: The text holds no two snapshots.
  """
  rows = text.splitlines()
  lines = [r for r in rows if r.startswith("cpu ")]
  ncpu = [int(r) for r in rows if r.strip().isdigit()]
  if len(lines) < 2 or not ncpu:
    raise ValueError(f"/proc/stat: two snapshots expected in {text!r}")
  a, b = parse_cpu_line(lines[0]), parse_cpu_line(lines[-1])
  total = b["total"] - a["total"]
  if total <= 0:
    raise ValueError("/proc/stat: no time passed")
  n = ncpu[0]
  out = {k: (b[k] - a[k]) / total * n for k in ("busy", "softirq",
                                                "system")}
  out["ncpu"] = n
  return out

def summarize(values):
  """Median and spread of repeated measurements.

  Args:
    values: The measurements; None entries (failures) are counted only.

  Returns:
    {median, min, max, n, failed, spread_pct}; spread is (max - min) as
    a percentage of the median. None-valued when nothing was measured.
  """
  ok = [v for v in values if v is not None]
  out = {"n": len(ok), "failed": len(values) - len(ok)}
  if not ok:
    return out | {"median": None, "min": None, "max": None,
                  "spread_pct": None}
  med = statistics.median(ok)
  return out | {"median": med, "min": min(ok), "max": max(ok),
                "spread_pct": ((max(ok) - min(ok)) / med * 100
                               if med else None)}

METRICS = {
    "iperf_tcp": ("gbps", "retransmits"),
    "iperf_udp": ("pps", "gbps", "loss_pct"),
    "netperf": ("p50_latency", "p90_latency", "p99_latency",
                "mean_latency", "transaction_rate"),
}

def aggregate(runs):
  """Summarizes runs by path and test.

  Args:
    runs: Dicts with path, test, kind, result (or None) and cpu.

  Returns:
    {path: {test: {metric: summary}}}, the CPU of node A and B among the
    metrics as cpu_a_busy, cpu_a_softirq, cpu_b_busy, cpu_b_softirq.
  """
  groups = {}
  for r in runs:
    groups.setdefault((r["path"], r["test"]), []).append(r)
  out = {}
  for (path, test), rs in groups.items():
    kind = rs[0]["kind"]
    m = {}
    for metric in METRICS[kind]:
      m[metric] = summarize([(r["result"] or {}).get(metric) for r in rs])
    for node in ("a", "b"):
      for k in ("busy", "softirq"):
        m[f"cpu_{node}_{k}"] = summarize(
            [((r.get("cpu") or {}).get(node) or {}).get(k) for r in rs])
    out.setdefault(path, {})[test] = m
  return out

def parse_quantity_bytes(text):
  """Converts a Kubernetes memory quantity ("12Mi", "3G") to bytes."""
  units = {"Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "K": 1e3, "M": 1e6,
           "G": 1e9, "k": 1e3}
  m = re.fullmatch(r"([0-9.]+)([A-Za-z]*)", text.strip())
  if not m:
    raise ValueError(f"quantity: {text!r}")
  return float(m.group(1)) * units.get(m.group(2), 1)

def agent_usage(summary, patterns=AGENTS):
  """The CNI's pods' memory and cumulative CPU on one node.

  Args:
    summary: The kubelet's /stats/summary answer, decoded.
    patterns: {group: pod name regex}; only kube-system pods are read.

  Returns:
    {group: {pods, memory_bytes (working set), cpu_ns (cumulative)}}
    for each group with a pod on the node.
  """
  out = {}
  for pod in summary.get("pods", []):
    ref = pod["podRef"]
    if ref["namespace"] != "kube-system":
      continue
    for group, pat in patterns.items():
      if not re.search(pat, ref["name"]):
        continue
      g = out.setdefault(group, {"pods": [], "memory_bytes": 0,
                                 "cpu_ns": 0})
      g["pods"].append(ref["name"])
      for c in pod.get("containers", []):
        g["memory_bytes"] += (c.get("memory") or {}).get(
            "workingSetBytes", 0)
        g["cpu_ns"] += (c.get("cpu") or {}).get("usageCoreNanoSeconds", 0)
  return out

def detect_cni(pod_names):
  """Names the cluster's CNI from its kube-system pods.

  Args:
    pod_names: Names of the pods in kube-system.

  Returns:
    "f", "dataplane-v2", "calico", "cilium" or "unknown"; and whether
    kube-proxy runs.
  """
  cni = "unknown"
  for group in ("f", "dataplane-v2", "calico", "cilium"):
    if any(re.search(AGENTS[group], n) for n in pod_names):
      cni = group
      break
  return cni, any(re.search(AGENTS["kube-proxy"], n) for n in pod_names)

# f-agent's metrics a policy phase records on every node: whether the
# node enforces the cluster's NetworkPolicies as written, and how the
# compiles went (docs/observability.md).
AGENT_METRICS = ("f_agent_policy_stale", "f_agent_policy_stale_policies",
                 "f_agent_compiles_total")

def parse_metrics(text, names=AGENT_METRICS):
  """Reads the named series from a Prometheus text exposition.

  Args:
    text: The /metrics answer.
    names: Metric names to keep.

  Returns:
    {series as written, labels included: value}, for the series of the
    named metrics.
  """
  out = {}
  for line in text.splitlines():
    if not line or line.startswith("#"):
      continue
    series, _, value = line.rpartition(" ")
    name = series.split("{", 1)[0]
    if name in names:
      try:
        out[series] = float(value)
      except ValueError:
        continue
  return out

def command(kind, test, target, duration):
  """The client's command line for one test.

  Args:
    kind: "iperf_tcp", "iperf_udp" or "netperf".
    test: The test's name (TESTS).
    target: Address of the server or the ClusterIP.
    duration: Seconds.

  Returns:
    The argv.
  """
  if kind == "iperf_tcp":
    streams = test.rsplit("_", 1)[1]
    return ["iperf3", "-c", target, "-p", str(IPERF_PORT), "-t",
            str(duration), "-O", "2", "-P", streams, "-J"]
  if kind == "iperf_udp":
    return ["iperf3", "-c", target, "-p", str(IPERF_PORT), "-u", "-b",
            "0", "-l", "64", "-t", str(duration), "-P", "4", "-J"]
  mode = {"tcp_rr": "TCP_RR", "tcp_crr": "TCP_CRR"}[test]
  return ["netperf", "-H", target, "-p", str(NETPERF_PORT), "-t", mode,
          "-l", str(duration), "-P", "0", "--", "-P",
          f",{NETPERF_DATA_PORT}", "-r", "1,1", "-o",
          ",".join(NETPERF_FIELDS)]

def duration_of(test, base):
  """Seconds a test runs: base for streams and RR, 10 for CRR and UDP."""
  return min(base, 10) if test in ("tcp_crr", "udp_64") else base

# --- Manifests ----------------------------------------------------------

def bench_pod(name, node, labels, serve):
  """A pod of the benchmark: ubuntu, tools installed, pinned to a node.

  Args:
    name: Pod name.
    node: Node name.
    labels: Pod labels.
    serve: Whether it runs netserver and iperf3's server.

  Returns:
    The Pod, as a dict.
  """
  script = SETUP + (SERVE if serve else "") + (
      "touch /tmp/ready; exec sleep infinity")
  return {
      "apiVersion": "v1", "kind": "Pod",
      "metadata": {"name": name, "namespace": NAMESPACE, "labels": labels},
      "spec": {
          "nodeName": node,
          "serviceAccountName": "bench",
          "terminationGracePeriodSeconds": 1,
          "containers": [{
              "name": "main", "image": IMAGE,
              "command": ["bash", "-c", script],
              "securityContext": {"privileged": True},
              "readinessProbe": {"exec": {"command": ["test", "-f",
                                                      "/tmp/ready"]},
                                 "periodSeconds": 2},
              "volumeMounts": [{"name": "probe", "mountPath": "/bench"}],
          }],
          "volumes": [{"name": "probe",
                       "configMap": {"name": "svc-probe"}}],
      },
  }

def agnhost_pod(name, node, labels):
  """An agnhost serve-hostname pod: answers a TCP connection with its name.

  Args:
    name: Pod name (and so the answer).
    node: Node name.
    labels: Pod labels.

  Returns:
    The Pod, as a dict.
  """
  return {
      "apiVersion": "v1", "kind": "Pod",
      "metadata": {"name": name, "namespace": NAMESPACE, "labels": labels},
      "spec": {
          "nodeName": node,
          "terminationGracePeriodSeconds": 1,
          "containers": [{
              "name": "main", "image": AGNHOST,
              "args": ["serve-hostname", "--tcp", "--http=false",
                       "--port", str(SCALE_PORT)],
              "ports": [{"containerPort": SCALE_PORT}],
          }],
      },
  }

def manifests(nodes, probe_source):
  """Everything the benchmark creates before it measures.

  Args:
    nodes: Three node names, A, B and C.
    probe_source: svc_probe.py's text.

  Returns:
    A v1 List.
  """
  a, b, c = nodes
  rules = [{"apiGroups": [""], "resources": ["services"],
            "verbs": ["create", "delete", "get", "list", "patch"]}]
  items = [
      {"apiVersion": "v1", "kind": "ServiceAccount",
       "metadata": {"name": "bench", "namespace": NAMESPACE}},
      {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
       "metadata": {"name": "bench", "namespace": NAMESPACE},
       "rules": rules},
      {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
       "metadata": {"name": "bench", "namespace": NAMESPACE},
       "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
                   "name": "bench"},
       "subjects": [{"kind": "ServiceAccount", "name": "bench",
                     "namespace": NAMESPACE}]},
      {"apiVersion": "v1", "kind": "ConfigMap",
       "metadata": {"name": "svc-probe", "namespace": NAMESPACE},
       "data": {"svc_probe.py": probe_source}},
      bench_pod("client", a, {"app": "bench-client", "role": "client"},
                False),
      bench_pod("srv-same", a, {"app": "bench-srv-same"}, True),
      bench_pod("srv-cross", b, {"app": "bench-srv"}, True),
      # The Service's own backend, so that no test reaches one server both
      # directly and through a ClusterIP from the same client ports (the
      # `collision` check does that on purpose, once).
      bench_pod("srv-svc", b, {"app": "bench-svc-backend"}, True),
      {"apiVersion": "v1", "kind": "Service",
       "metadata": {"name": "bench-svc", "namespace": NAMESPACE},
       "spec": {"selector": {"app": "bench-svc-backend"}, "ports": [
           {"name": "np", "port": NETPERF_PORT, "protocol": "TCP"},
           {"name": "npd", "port": NETPERF_DATA_PORT, "protocol": "TCP"},
           {"name": "ip", "port": IPERF_PORT, "protocol": "TCP"},
           {"name": "ipu", "port": IPERF_PORT, "protocol": "UDP"}]}},
      {"apiVersion": "v1", "kind": "Service",
       "metadata": {"name": "bench-svc-cross", "namespace": NAMESPACE},
       "spec": {"selector": {"app": "bench-srv"}, "ports": [
           {"name": "np", "port": NETPERF_PORT, "protocol": "TCP"}]}},
  ]
  return {"apiVersion": "v1", "kind": "List", "items": items}

def scale_manifests(nodes):
  """The Service-programming test's backends.

  Args:
    nodes: Three node names; the backends go on B and C.

  Returns:
    A v1 List: two `app=scale` backends on C, `probe-a` on B, `probe-b`
    on C.
  """
  _, b, c = nodes
  return {"apiVersion": "v1", "kind": "List", "items": [
      agnhost_pod("scale-0", c, {"app": "scale"}),
      agnhost_pod("scale-1", c, {"app": "scale"}),
      agnhost_pod("probe-a", b, {"probe": "a"}),
      agnhost_pod("probe-b", c, {"probe": "b"}),
  ]}

def policies(count):
  """`count` NetworkPolicies selecting the server, and one admitting the client.

  Each of the `count` admits a label no pod has, so together they
  isolate the server and leave only the last one's rule to match.

  Args:
    count: How many non-matching policies.

  Returns:
    A v1 List.
  """
  ports = [{"protocol": "TCP", "port": p}
           for p in (NETPERF_PORT, NETPERF_DATA_PORT, IPERF_PORT)]
  ports.append({"protocol": "UDP", "port": IPERF_PORT})

  def policy(name, peer):
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": NAMESPACE,
                         "labels": {"cni-bench": "policy"}},
            "spec": {"podSelector": {"matchLabels": {"app": "bench-srv"}},
                     "policyTypes": ["Ingress"],
                     "ingress": [{"from": [{"podSelector": {
                         "matchLabels": peer}}], "ports": ports}]}}

  items = [policy(f"bench-np-{i}", {"bench-np": str(i)})
           for i in range(count)]
  items.append(policy("bench-allow-client", {"role": "client"}))
  return {"apiVersion": "v1", "kind": "List", "items": items}

# --- The cluster --------------------------------------------------------

class Kubectl:
  """Runs kubectl against one cluster."""

  def __init__(self, kubeconfig=None, context=None, binary="kubectl",
               runner=subprocess.run):
    self.base = [binary]
    if kubeconfig:
      self.base += ["--kubeconfig", str(kubeconfig)]
    if context:
      self.base += ["--context", context]
    self.runner = runner

  def __call__(self, *args, stdin=None, timeout=300, check=True):
    """Runs one kubectl command and returns its stdout."""
    r = self.runner(self.base + list(args), input=stdin,
                    capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
      raise RuntimeError(f"kubectl {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout

  def json(self, *args, **kw):
    """Runs kubectl with -o json and decodes the answer."""
    return json.loads(self(*args, "-o", "json", **kw))

  def apply(self, obj, timeout=300):
    """Applies an object (a List) given as a dict."""
    return self("apply", "-f", "-", stdin=json.dumps(obj), timeout=timeout)

  def exec(self, pod, argv, timeout=300, check=True):
    """Runs argv in a pod of the benchmark's namespace."""
    return self("exec", "-n", NAMESPACE, pod, "--", *argv,
                timeout=timeout, check=check)

  def popen(self, pod, argv):
    """Starts argv in a pod without waiting for it."""
    return subprocess.Popen(
        self.base + ["exec", "-n", NAMESPACE, pod, "--"] + argv,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def log(msg):
  """Prints a progress line with the time."""
  now = datetime.datetime.now().strftime("%H:%M:%S")
  print(f"[{now}] {msg}", file=sys.stderr, flush=True)

class Bench:
  """One run of the benchmark against one cluster."""

  def __init__(self, kubectl, args):
    self.k = kubectl
    self.args = args
    self.out = {"label": args.label, "runs": [], "checks": {}}
    self.exec_failures = 0
    self.policy_counts = [int(x) for x in str(args.policies).split(",")
                          if x and int(x) > 0]
    self.paths = [x for x in args.paths.split(",") if x]
    unknown = set(self.paths) - set(PATHS)
    if unknown:
      raise ValueError(f"unknown paths {sorted(unknown)}")

  def info(self):
    """Records the cluster: nodes, versions, the CNI and its images."""
    nodes = self.k.json("get", "nodes")["items"]
    nodes.sort(key=lambda n: n["metadata"]["name"])
    if len(nodes) < 3:
      raise RuntimeError("three schedulable nodes are needed")
    self.nodes = [n["metadata"]["name"] for n in nodes[:3]]
    self.node_ips = {
        n["metadata"]["name"]: next(
            (a["address"] for a in n["status"].get("addresses", [])
             if a["type"] == "InternalIP"), None) for n in nodes[:3]}
    pods = self.k.json("get", "pods", "-n", "kube-system")["items"]
    names = [p["metadata"]["name"] for p in pods]
    cni, kube_proxy = detect_cni(names)
    images = sorted({c["image"] for p in pods
                     for c in p["spec"]["containers"]
                     if any(re.search(AGENTS[g], p["metadata"]["name"])
                            for g in AGENTS)})
    version = self.k.json("version")
    ni = nodes[0]["status"]["nodeInfo"]
    labels = nodes[0]["metadata"]["labels"]
    self.out["cluster"] = {
        "cni": cni, "kube_proxy": kube_proxy, "agent_images": images,
        "server_version": version["serverVersion"]["gitVersion"],
        "kubelet": ni["kubeletVersion"], "kernel": ni["kernelVersion"],
        "os_image": ni["osImage"], "runtime": ni["containerRuntimeVersion"],
        "instance_type": labels.get("node.kubernetes.io/instance-type"),
        "zone": labels.get("topology.kubernetes.io/zone"),
        "nodes": self.nodes, "cpus": nodes[0]["status"]["capacity"]["cpu"],
    }
    log(f"cluster: {self.out['cluster']}")

  def setup(self):
    """Creates the namespace and the pods, and waits until they are ready."""
    # A namespace an earlier run is still deleting cannot take new pods.
    for _ in range(120):
      phase = self.k("get", "namespace", NAMESPACE, "-o",
                     "jsonpath={.status.phase}", check=False).strip()
      if phase != "Terminating":
        break
      time.sleep(5)
    self.k("create", "namespace", NAMESPACE, check=False)
    probe = (HERE / "svc_probe.py").read_text()
    self.k.apply(manifests(self.nodes, probe))
    self.k("wait", "-n", NAMESPACE, "--for=condition=Ready", "pod",
           "client", "srv-same", "srv-cross", "srv-svc", "--timeout=600s",
           timeout=620)
    ips = {}
    for pod in ("srv-same", "srv-cross"):
      ips[pod] = self.k("get", "pod", "-n", NAMESPACE, pod, "-o",
                        "jsonpath={.status.podIP}").strip()
    svc, self.vip_cross = (
        self.k("get", "svc", "-n", NAMESPACE, name, "-o",
               "jsonpath={.spec.clusterIP}").strip()
        for name in ("bench-svc", "bench-svc-cross"))
    self.targets = {"same_node": ips["srv-same"],
                    "cross_node": ips["srv-cross"], "service": svc,
                    "policy": ips["srv-cross"]}
    mtu = self.k.exec("client", ["cat", "/sys/class/net/eth0/mtu"]).strip()
    self.out["targets"] = self.targets
    self.out["cluster"]["pod_mtu"] = int(mtu)
    log(f"targets {self.targets}, pod MTU {mtu}")

  def usage(self):
    """The CNI's pods' memory and CPU on every node, from the kubelet."""
    out = {}
    for node in self.nodes:
      raw = self.k("get", "--raw",
                   f"/api/v1/nodes/{node}/proxy/stats/summary")
      out[node] = agent_usage(json.loads(raw))
    return {"time": time.time(), "nodes": out}

  def detach(self, pod, name, script):
    """Starts a shell script in a pod, its output to /tmp/<name>.out.

    The script runs on in the pod whether or not the exec that started it
    survives: on a node a flood saturates, the API server's stream to the
    kubelet can break, and a test read through it would be cut short.
    """
    inner = (f"rm -f /tmp/{name}.out /tmp/{name}.done; "
             f"({script}) > /tmp/{name}.out 2>&1; "
             f"echo $? > /tmp/{name}.done")
    self.k.exec(pod, ["sh", "-c", f"setsid sh -c {shlex.quote(inner)} "
                      "</dev/null >/dev/null 2>&1 &"], timeout=60)

  def collect(self, pod, name, deadline):
    """Waits for a detached script and returns its output.

    Raises:
      RuntimeError: It did not finish by `deadline` (time.time()).
    """
    while time.time() < deadline:
      try:
        done = self.k.exec(pod, ["cat", f"/tmp/{name}.done"], check=False,
                           timeout=30)
        if done.strip():
          return self.k.exec(pod, ["cat", f"/tmp/{name}.out"], timeout=30)
      except (RuntimeError, subprocess.TimeoutExpired):
        self.exec_failures += 1
      time.sleep(2)
    raise RuntimeError(f"{pod}: {name} did not finish")

  def measure(self, kind, argv, duration, attempts=3):
    """Runs one test in the client and parses its output.

    iperf3's server takes one test at a time and needs a moment after
    each; a test it refuses as busy is retried.

    Returns:
      The parsed result.
    """
    for attempt in range(attempts):
      self.detach("client", "test", shlex.join(argv))
      time.sleep(duration)
      out = self.collect("client", "test", time.time() + duration + 90)
      try:
        return (parse_netperf(out) if kind == "netperf"
                else parse_iperf3(out))
      except ValueError as e:
        if "busy" not in str(e) or attempt == attempts - 1:
          raise ValueError(f"{e}; output ends {out[-400:]!r}") from e
        time.sleep(3)
    raise AssertionError("unreachable")

  def run_one(self, path, test, duration, rep):
    """Runs one test with CPU sampling on nodes A and B.

    Returns:
      The run's record.
    """
    kind = TESTS[test]
    argv = command(kind, test, self.targets[path], duration)
    # Let the previous test's server side wind down.
    time.sleep(1)
    # The steady state: skip the first two and the last two seconds.
    window = max(duration - 4, 1)
    sampler = (f"sleep 2; head -1 /proc/stat; grep -c '^cpu[0-9]' "
               f"/proc/stat; sleep {window}; head -1 /proc/stat")
    pods = {"a": "client", "b": "srv-cross"}
    for pod in pods.values():
      self.detach(pod, "cpu", sampler)
    rec = {"path": path, "test": test, "kind": kind, "rep": rep,
           "duration": duration, "argv": argv, "result": None, "cpu": {}}
    failures = self.exec_failures
    try:
      rec["result"] = self.measure(kind, argv, duration)
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
      rec["error"] = str(e)[:1200]
    for node, pod in pods.items():
      try:
        out = self.collect(pod, "cpu", time.time() + 60)
        rec["cpu"][node] = parse_proc_stat(out)
      except (RuntimeError, ValueError) as e:
        rec["cpu"][node] = None
        rec.setdefault("cpu_error", str(e)[:200])
    # Execs that failed while the test ran: the node's own traffic (the
    # API server's stream to its kubelet) suffering under the test.
    rec["exec_failures"] = self.exec_failures - failures
    log(f"{path:10} {test:13} rep {rep}: {rec['result']} "
        f"cpu {rec['cpu']} exec failures {rec['exec_failures']}"
        + (f" ERROR {rec['error']}" if "error" in rec else ""))
    return rec

  def idle_cpu(self):
    """Nodes A and B at rest, as the reference for the tests' CPU."""
    sampler = ["sh", "-c", "head -1 /proc/stat; grep -c '^cpu[0-9]' "
               "/proc/stat; sleep 10; head -1 /proc/stat"]
    out = {}
    for node, pod in (("a", "client"), ("b", "srv-cross")):
      out[node] = parse_proc_stat(self.k.exec(pod, sampler))
    self.out["idle_cpu"] = out
    log(f"idle cpu {out}")

  def reachable(self, pod, ip, port, timeout=3):
    """Whether pod can open a TCP connection to ip:port."""
    script = f"timeout {timeout} bash -c '</dev/tcp/{ip}/{port}'"
    try:
      self.k.exec(pod, ["bash", "-c", script], timeout=timeout + 30)
      return True
    except RuntimeError:
      return False

  def agent_metrics(self, port=9890):
    """f-agent's policy metrics on every node, read from the client pod.

    Returns:
      {node: parse_metrics()'s answer, or the error}.
    """
    out = {}
    for node, ip in self.node_ips.items():
      script = ("import urllib.request as u; print(u.urlopen("
                f"'http://{ip}:{port}/metrics', timeout=5).read().decode())")
      try:
        out[node] = parse_metrics(self.k.exec(
            "client", ["python3", "-c", script], timeout=60))
      except (RuntimeError, subprocess.TimeoutExpired) as e:
        out[node] = {"error": str(e)[:200]}
    return out

  def collision(self):
    """A direct connection reusing a recent ClusterIP connection's 4-tuple.

    Connects to srv-cross through `bench-svc-cross` from one source port,
    closes, then connects to srv-cross's own address from the same port.
    """
    argv = ["python3", "/bench/svc_probe.py", "collide", "--namespace",
            NAMESPACE, "--vip", self.vip_cross, "--backend",
            self.targets["cross_node"], "--port", str(NETPERF_PORT)]
    res = json.loads(self.k.exec("client", argv, timeout=120))
    self.out["checks"]["collision"] = res
    log(f"collision check {res}")

  def perf(self):
    """The datapath tests, every path, `reps` repetitions interleaved."""
    d = self.args.duration
    # Warm-up: every test once, short, on every path; not recorded.
    for path in self.paths:
      for test in TESTS:
        argv = command(TESTS[test], test, self.targets[path], 3)
        try:
          self.detach("client", "test", shlex.join(argv))
          time.sleep(3)
          self.collect("client", "test", time.time() + 90)
        except (RuntimeError, subprocess.TimeoutExpired) as e:
          log(f"warm-up {path} {test}: {e}")
        time.sleep(1)
    log("warm-up done")
    self.out["usage_before"] = self.usage()
    t0 = time.time()
    for rep in range(self.args.reps):
      for path in self.paths:
        for test in TESTS:
          self.out["runs"].append(
              self.run_one(path, test, duration_of(test, d), rep))
    self.out["perf_seconds"] = time.time() - t0
    self.out["usage_after"] = self.usage()

  def policy(self, count):
    """The cross-node tests with `count` + 1 NetworkPolicies on the server.

    Records, under checks["policy_<count>"], whether the policies came
    into force as written: the unlabelled srv-same refused, the client
    admitted. The tests' path is `policy_<count>`.
    """
    ip = self.targets["cross_node"]
    checks = self.out["checks"].setdefault(f"policy_{count}", {})
    checks["unlabelled_before"] = self.reachable("srv-same", ip,
                                                 NETPERF_PORT)
    t0 = time.time()
    # kubectl creates the policies one request at a time: 1,001 of them
    # take minutes, which the wait below must not count against the CNI.
    self.k.apply(policies(count), timeout=900)
    applied = time.time()
    checks["applied_after_s"] = applied - t0
    # Until the unlabelled pod is refused, the policies are not in force.
    enforced = None
    while time.time() - applied < 120:
      if not self.reachable("srv-same", ip, NETPERF_PORT, timeout=2):
        enforced = time.time() - t0
        break
    checks["enforced_after_s"] = enforced
    # Give a CNI that programs them one at a time the rest of a minute.
    time.sleep(max(0, 60 - (time.time() - t0)))
    checks["unlabelled_refused"] = not self.reachable("srv-same", ip,
                                                      NETPERF_PORT)
    checks["client_allowed"] = self.reachable("client", ip, NETPERF_PORT)
    if self.out["cluster"]["cni"] == "f":
      checks["agent_metrics"] = self.agent_metrics()
    log(f"policy {count} checks {checks}")
    self.targets[f"policy_{count}"] = ip
    d = self.args.duration
    for rep in range(self.args.reps):
      for test in POLICY_TESTS:
        self.out["runs"].append(self.run_one(
            f"policy_{count}", test, duration_of(test, d), rep))
    self.k("delete", "networkpolicy", "-n", NAMESPACE, "-l",
           "cni-bench=policy", "--wait=false")
    # Until the unlabelled pod is admitted again, they are not all gone.
    t1 = time.time()
    while time.time() - t1 < 180:
      if self.reachable("srv-same", ip, NETPERF_PORT, timeout=2):
        break
    checks["removed_after_s"] = time.time() - t1

  def scale(self):
    """The Service-programming test, at each total of `--scale`."""
    self.k.apply(scale_manifests(self.nodes))
    self.k("wait", "-n", NAMESPACE, "--for=condition=Ready", "pod",
           "scale-0", "scale-1", "probe-a", "probe-b", "--timeout=300s",
           timeout=320)
    res = {"steps": []}
    self.out["scale"] = res

    def probe_svc(mode, *extra, timeout=1800):
      argv = ["python3", "/bench/svc_probe.py", mode, "--namespace",
              NAMESPACE] + list(extra)
      return json.loads(self.k.exec("client", argv, timeout=timeout))

    have = 0
    totals = [0] + [int(x) for x in self.args.scale.split(",") if x]
    for total in totals:
      step = {"total": total}
      if total > have:
        log(f"creating Services {have}..{total}")
        step["batch"] = probe_svc("batch", "--start", str(have), "--count",
                                  str(total - have), "--timeout", "180")
        have = total
        log(f"batch {step['batch']}")
      step["probe"] = probe_svc("probe", "--tag", str(total), "--reps",
                                str(self.args.probe_reps), "--timeout",
                                "60")
      log(f"probe at {total}: {step['probe']}")
      step["usage"] = self.usage()
      res["steps"].append(step)
      self.write()

  def write(self):
    """Writes what has been measured so far."""
    self.out["summary"] = aggregate(self.out["runs"])
    path = pathlib.Path(self.args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(self.out, indent=1, sort_keys=True) + "\n")

  def run(self):
    """Runs every phase asked for, writing the results after each."""
    self.out["started"] = datetime.datetime.now(
        datetime.timezone.utc).isoformat(timespec="seconds")
    self.out["params"] = {k: v for k, v in vars(self.args).items()
                          if k not in ("kubeconfig",)}
    self.info()
    try:
      self.setup()
      self.idle_cpu()
      self.write()
      if not self.args.skip_perf:
        self.perf()
        self.write()
      for count in self.policy_counts:
        if self.args.skip_perf:
          break
        self.policy(count)
        self.write()
      # Last of the datapath checks: what it leaves behind cannot touch
      # the tests.
      self.collision()
      self.write()
      if self.args.scale:
        self.scale()
    finally:
      self.out["finished"] = datetime.datetime.now(
          datetime.timezone.utc).isoformat(timespec="seconds")
      self.write()
      if not self.args.keep:
        self.k("delete", "namespace", NAMESPACE, "--wait=false",
               check=False)

# The report's rows, each path: (test, metric, label, scale, format).
REPORT_ROWS = [
    ("tcp_stream_1", "gbps", "TCP, 1 stream, Gb/s", 1, ".1f"),
    ("tcp_stream_8", "gbps", "TCP, 8 streams, Gb/s", 1, ".1f"),
    ("tcp_rr", "p50_latency", "TCP_RR p50, µs", 1, ".0f"),
    ("tcp_rr", "p99_latency", "TCP_RR p99, µs", 1, ".0f"),
    ("tcp_crr", "transaction_rate", "TCP_CRR, conn/s", 1,
     ",.0f"),
    ("udp_64", "pps", "UDP 64 B, kpps received", 1e-3, ",.0f"),
    ("udp_64", "loss_pct", "UDP 64 B, loss %", 1, ".1f"),
]
REPORT_PATHS = [("same_node", "same node"), ("cross_node", "across nodes"),
                ("service", "ClusterIP, backend on another node"),
                ("policy_20", "across nodes, 20 + 1 policies"),
                ("policy_100", "across nodes, 100 + 1 policies"),
                ("policy_1000", "across nodes, 1,000 + 1 policies")]

def fmt_summary(s, scale, spec):
  """`median (min-max)` of a summary, or why there is none."""
  if not s or s.get("median") is None:
    if s and s.get("failed"):
      return f"failed ({s['failed']} of {s['failed']})"
    return "-"
  med = format(s["median"] * scale, spec)
  if s["n"] < 2:
    return med
  lo, hi = (format(s[k] * scale, spec) for k in ("min", "max"))
  out = f"{med} ({lo}-{hi})"
  return out + (f", {s['failed']} failed" if s["failed"] else "")

def fmt_cores(before, after, group):
  """A group's average CPU per node between two usage() snapshots."""
  secs = after["time"] - before["time"]
  used = [after["nodes"][n][group]["cpu_ns"] - b[group]["cpu_ns"]
          for n, b in before["nodes"].items()
          if group in b and group in after["nodes"].get(n, {})]
  if not used or secs <= 0:
    return "-"
  return f"{statistics.mean(used) / 1e9 / secs:.2f}"

def report(doc):
  """Markdown tables of a merged results document.

  Args:
    doc: merge()'s output, decoded.

  Returns:
    The tables, as text: per path the datapath tests, then the CPU, the
    CNI's memory, Service programming and the checks.
  """
  clusters = doc["clusters"]
  head = "| | " + " | ".join(c["label"] for c in clusters) + " |\n"
  head += "|---" * (len(clusters) + 1) + "|\n"
  out = []
  for path, title in REPORT_PATHS:
    if not any(path in c.get("summary", {}) for c in clusters):
      continue
    out.append(f"**{title}**, median (min-max) of the runs\n\n" + head)
    for test, metric, label, scale, spec in REPORT_ROWS:
      cells = [fmt_summary(c.get("summary", {}).get(path, {}).get(
          test, {}).get(metric), scale, spec) for c in clusters]
      if all(x == "-" for x in cells):
        continue
      out[-1] += f"| {label} | " + " | ".join(cells) + " |\n"
  # CPU of nodes A and B together, less the idle reference.
  out.append("**CPU of the two nodes, cores (busy, of which softirq), "
             "less idle**\n\n" + head)
  for path, test, label in [
      ("cross_node", "tcp_stream_8", "across nodes, TCP 8 streams"),
      ("cross_node", "tcp_crr", "across nodes, TCP_CRR"),
      ("service", "tcp_crr", "ClusterIP, TCP_CRR"),
      ("cross_node", "udp_64", "across nodes, UDP 64 B")]:
    cells = []
    for c in clusters:
      m = c.get("summary", {}).get(path, {}).get(test)
      idle = c.get("idle_cpu", {})
      if not m or m["cpu_a_busy"]["median"] is None:
        cells.append("-")
        continue
      busy = (m["cpu_a_busy"]["median"] + m["cpu_b_busy"]["median"]
              - idle["a"]["busy"] - idle["b"]["busy"])
      soft = m["cpu_a_softirq"]["median"] + m["cpu_b_softirq"]["median"]
      cells.append(f"{busy:.2f} ({soft:.2f})")
    out[-1] += f"| {label} | " + " | ".join(cells) + " |\n"
  out.append("**The CNI's own pods, per node, working set MiB** (after "
             "the datapath tests; after 4,000 Services)\n\n" + head)
  groups = sorted({g for c in clusters for n in c.get("usage_after", {}).get(
      "nodes", {}).values() for g in n})
  for g in groups:
    cells = []
    for c in clusters:
      vals = []
      for snap in (c.get("usage_after"),
                   (c.get("scale", {}).get("steps") or [{}])[-1].get(
                       "usage")):
        nodes = (snap or {}).get("nodes", {}).values()
        mem = [n[g]["memory_bytes"] for n in nodes if g in n]
        vals.append(f"{statistics.mean(mem) / 2**20:.0f}" if mem else "-")
      cells.append("; ".join(vals) if vals[0] != "-" else "-")
    out[-1] += f"| {g} | " + " | ".join(cells) + " |\n"
  out.append("**The CNI's own pods' CPU, cores per node**, while the last "
             "batch of Services was created and probed\n\n" + head)
  for g in groups:
    cells = []
    for c in clusters:
      steps = c.get("scale", {}).get("steps", [])
      cells.append(fmt_cores(steps[-2]["usage"], steps[-1]["usage"], g)
                   if len(steps) >= 2 else "-")
    out[-1] += f"| {g} | " + " | ".join(cells) + " |\n"
  out.append("**Service programming**, seconds\n\n" + head)
  totals = sorted({s["total"] for c in clusters
                   for s in c.get("scale", {}).get("steps", [])})
  for total in totals:
    rows = {"create": [], "change": [], "batch": []}
    for c in clusters:
      step = next((s for s in c.get("scale", {}).get("steps", [])
                   if s["total"] == total), None)
      if step is None:
        for v in rows.values():
          v.append("-")
        continue
      reps = step["probe"]["reps"]
      for key, field in (("create", "create_to_connect_s"),
                         ("change", "backend_change_s")):
        vals = [r.get(field) for r in reps]
        ok = [v for v in vals if v is not None]
        cell = (f"{statistics.median(ok):.2f} ({min(ok):.2f}-"
                f"{max(ok):.2f})" if ok else "never")
        if len(ok) < len(vals):
          cell += f", {len(vals) - len(ok)} of {len(vals)} never"
        rows[key].append(cell)
      b = step.get("batch")
      rows["batch"].append(
          "-" if not b else "never" if b["last_reachable_s"] is None
          else f"{b['last_reachable_s']:.1f} ({b['count']:,} created in "
          f"{b['api_s']:.1f})")
    n = f"{total:,} Services" if total else "no other Services"
    out[-1] += (f"| {n}: a new one, created to first connection | "
                + " | ".join(rows["create"]) + " |\n")
    out[-1] += (f"| {n}: its selector changed, to the new backend | "
                + " | ".join(rows["change"]) + " |\n")
    if total:
      out[-1] += (f"| batch up to {n}: start to the last one answering | "
                  + " | ".join(rows["batch"]) + " |\n")
  out.append("**Checks**\n\n" + head)
  keys = sorted({k for c in clusters for k in c.get("checks", {})})
  for k in keys:
    cells = []
    for c in clusters:
      v = c.get("checks", {}).get(k)
      if k == "collision" and v:
        v = "connects" if v["direct_after_vip_ok"] else (
            "times out: " + str(v["direct_same_sport"].get("error")))
      elif isinstance(v, dict):
        # Per-node detail (agent_metrics) stays in the file.
        v = ", ".join(f"{a} {round(b, 1) if isinstance(b, float) else b}"
                      for a, b in v.items() if not isinstance(b, dict))
      cells.append(str(v))
    out[-1] += f"| {k} | " + " | ".join(cells) + " |\n"
  return "\n".join(out)

def merge(results, notes=None):
  """Puts several clusters' results into one document.

  Args:
    results: Each cluster's output, as decoded JSON.
    notes: Free text recorded with them.

  Returns:
    {"clusters": [...], "notes": ...}: f first, then Dataplane V2, then
    Calico, then upstream Cilium, then anything else.
  """
  order = ["f", "dataplane-v2", "calico", "cilium"]

  def rank(r):
    cni = r["cluster"]["cni"]
    return (order.index(cni) if cni in order else len(order), cni)

  return {"notes": notes or "", "clusters": sorted(results, key=rank)}

def main(argv=None):
  """Parses arguments and runs the benchmark.

  `cni_bench.py merge OUT IN...` instead writes the results of several
  runs, one per cluster, into one file (what docs/perf-data holds), and
  `cni_bench.py report FILE` prints such a file's tables as markdown.
  """
  argv = sys.argv[1:] if argv is None else argv
  if argv[:1] == ["report"]:
    print(report(json.loads(pathlib.Path(argv[1]).read_text())))
    return
  if argv[:1] == ["merge"]:
    out, *ins = argv[1:]
    docs = [json.loads(pathlib.Path(i).read_text()) for i in ins]
    pathlib.Path(out).write_text(
        json.dumps(merge(docs), indent=1, sort_keys=True) + "\n")
    return
  p = argparse.ArgumentParser(
      description=__doc__.splitlines()[0],
      formatter_class=argparse.RawDescriptionHelpFormatter)
  p.add_argument("--kubeconfig")
  p.add_argument("--context")
  p.add_argument("--kubectl", default="kubectl")
  p.add_argument("--label", required=True,
                 help="name of this cluster in the results")
  p.add_argument("--out", required=True, help="JSON file to write")
  p.add_argument("--reps", type=int, default=3)
  p.add_argument("--duration", type=int, default=15,
                 help="seconds per throughput and RR test")
  p.add_argument("--policies", default="20,100,1000",
                 help="counts of non-matching policies on the server, "
                 "each a phase of its own; 0 or empty skips")
  # GKE's default Service range is a /20: 4,094 ClusterIPs in all.
  p.add_argument("--scale", default="1000,4000",
                 help="Service totals to reach; empty skips")
  p.add_argument("--paths", default=",".join(PATHS),
                 help="which of same_node, cross_node, service to run")
  p.add_argument("--probe-reps", type=int, default=5)
  p.add_argument("--skip-perf", action="store_true")
  p.add_argument("--keep", action="store_true",
                 help="leave the namespace in place")
  args = p.parse_args(argv)
  k = Kubectl(args.kubeconfig, args.context, args.kubectl)
  Bench(k, args).run()

if __name__ == "__main__":
  main()
